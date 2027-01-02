package proto

import (
	"crypto/rand"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// randomPad returns 20..120 random bytes so control/probe UDP frames never have a fixed wire size.
func randomPad() []byte {
	var b [1]byte
	_, _ = rand.Read(b[:])
	n := 20 + int(b[0]%101)
	pad := make([]byte, n)
	_, _ = rand.Read(pad)
	return pad
}

// jitterMs returns base +- span/2 milliseconds using crypto/rand.
func jitterMs(base, span int) time.Duration {
	var b [2]byte
	_, _ = rand.Read(b[:])
	off := int(uint16(b[0])|uint16(b[1])<<8) % span
	return time.Duration(base-span/2+off) * time.Millisecond
}

// VirtualAddr is a stable net.Addr exposed to KCP so port hopping is completely transparent
// to upper layers (KCP never sees the underlying UDP port change).
type VirtualAddr struct {
	SessionID uint32
}

func (a VirtualAddr) Network() string { return "h2u" }
func (a VirtualAddr) String() string  { return "h2u-peer" }

type udpSlot struct {
	conn     *net.UDPConn
	codec    *Codec
	peer     *net.UDPAddr // for client: fixed server UDP addr; for server: learned once on STUN, roamed only via RTP/RTCP
	seenSTUN map[[12]byte]struct{}
	seq      atomic.Uint64
	rtcpSeq  atomic.Uint64
	done     chan struct{}
}

type probeWaiter struct {
	txID [12]byte
	ch   chan struct{}
}

type kcpPacket struct {
	data []byte
}

// HopConn implements net.PacketConn over H2U zero-handshake encrypted UDP datagrams
// with make-before-break port & key hopping.
type HopConn struct {
	sessionID uint32
	isServer  bool
	outDir    uint8
	inDir     uint8

	mu       sync.RWMutex
	active   *udpSlot
	previous *udpSlot
	pending  *udpSlot // server-side candidate slot awaiting first authenticated client STUN/RTP packet
	closed   bool

	// kcpRx feeds FrameKCP payloads to kcp-go's ReadFrom loop.
	kcpRx chan kcpPacket

	// Optional callback for FrameUDP (raw UDP datagram proxying), drained in FIFO order by udpWorker.
	onUDP   func(payload []byte)
	udpRx   chan []byte
	udpOnce sync.Once

	// Optional callback for in-band control frames (FrameHopReq, FrameHopResp, FrameClose).
	onControl func(frameType uint8, payload []byte)

	// Optional channel notified when a STUN Binding Response (or FrameHopProbe) arrives for a given epoch.
	probeMu sync.Mutex
	probes  map[uint32]*probeWaiter

	readDeadline atomic.Value // time.Time
	lastRxUnix   atomic.Int64
	lastTxUnix   atomic.Int64
	dataBytes    atomic.Uint64

	closeOnce sync.Once
	closeCh   chan struct{}
}

// NewHopConn creates a HopConn bound to an initial UDP socket and codec.
// For client: peer is the server's UDP address. For server: peer may be nil (learned on first valid packet).
func NewHopConn(sessionID uint32, isServer bool, conn *net.UDPConn, codec *Codec, peer *net.UDPAddr) *HopConn {
	outDir, inDir := DirClientToServer, DirServerToClient
	if isServer {
		outDir, inDir = DirServerToClient, DirClientToServer
	}
	h := &HopConn{
		sessionID: sessionID,
		isServer:  isServer,
		outDir:    outDir,
		inDir:     inDir,
		kcpRx:     make(chan kcpPacket, 512),
		udpRx:     make(chan []byte, 256),
		probes:    make(map[uint32]*probeWaiter),
		closeCh:   make(chan struct{}),
	}
	h.readDeadline.Store(time.Time{})
	slot := &udpSlot{
		conn:  conn,
		codec: codec,
		peer:  peer,
		done:  make(chan struct{}),
	}
	h.active = slot
	go h.readLoop(slot)
	if isServer {
		go h.serverRTCPLoop()
	}
	return h
}

// serverRTCPLoop sends periodic asymmetric 64B SRTCP Sender Reports independently of client RR timing
// (avoids a detectable 1-RTT ping-pong echo pattern).
func (h *HopConn) serverRTCPLoop() {
	t := time.NewTimer(jitterMs(6000, 4000)) // 4..8s
	defer t.Stop()
	for {
		select {
		case <-h.closeCh:
			return
		case <-t.C:
			_ = h.SendRTCP()
			t.Reset(jitterMs(6000, 4000))
		}
	}
}

// SetUDPHandler registers a callback for FrameUDP payloads, executed in FIFO order on a dedicated worker
// so DNS/relay latency never stalls readLoop and UDP datagrams are not reordered.
func (h *HopConn) SetUDPHandler(fn func(payload []byte)) {
	h.mu.Lock()
	h.onUDP = fn
	h.mu.Unlock()
	if fn != nil {
		h.udpOnce.Do(func() {
			go h.udpWorker()
		})
	}
}

func (h *HopConn) udpWorker() {
	for {
		select {
		case <-h.closeCh:
			return
		case cp := <-h.udpRx:
			h.mu.RLock()
			fn := h.onUDP
			h.mu.RUnlock()
			if fn != nil {
				fn(cp)
			}
		}
	}
}

// SetControlHandler registers a callback for in-band control frames (FrameHopReq, FrameHopResp, FrameClose).
func (h *HopConn) SetControlHandler(fn func(frameType uint8, payload []byte)) {
	h.mu.Lock()
	h.onControl = fn
	h.mu.Unlock()
}

// SendRTCP sends a valid RFC 5761 SRTCP-like Sender/Receiver Report on the active UDP slot.
func (h *HopConn) SendRTCP() error {
	h.mu.RLock()
	slot := h.active
	closed := h.closed
	h.mu.RUnlock()
	if closed || slot == nil {
		return net.ErrClosed
	}
	return h.sendRTCPOnSlot(slot)
}

func (h *HopConn) sendRTCPOnSlot(slot *udpSlot) error {
	h.mu.RLock()
	peer := slot.peer
	h.mu.RUnlock()
	if peer == nil {
		return nil
	}
	seq := slot.rtcpSeq.Add(1)
	var pad [16]byte
	_, _ = rand.Read(pad[:])
	bp := GetBuf()
	pkt := slot.codec.SealRTCP((*bp)[:0], h.outDir, seq, pad[:])
	_, err := slot.conn.WriteToUDP(pkt, peer)
	PutBuf(bp)
	if err == nil {
		h.lastTxUnix.Store(time.Now().UnixNano())
	}
	return err
}

// LastRx returns the timestamp of the last authenticated UDP packet received.
func (h *HopConn) LastRx() time.Time {
	ns := h.lastRxUnix.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// LastTx returns the timestamp of the last UDP packet transmitted.
func (h *HopConn) LastTx() time.Time {
	ns := h.lastTxUnix.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

// DataBytes returns the number of payload bytes (KCP + UDP) transferred since the last ResetDataBytes.
func (h *HopConn) DataBytes() uint64 {
	return h.dataBytes.Load()
}

// ResetDataBytes zeroes the payload byte counter (called after a successful port hop).
func (h *HopConn) ResetDataBytes() {
	h.dataBytes.Store(0)
}

// SendFrame encrypts and sends an arbitrary H2U frame on the currently active slot.
func (h *HopConn) SendFrame(frameType uint8, payload []byte) error {
	h.mu.RLock()
	slot := h.active
	closed := h.closed
	h.mu.RUnlock()
	if closed || slot == nil {
		return net.ErrClosed
	}
	return h.sendOnSlot(slot, frameType, payload)
}

func (h *HopConn) sendOnSlot(slot *udpSlot, frameType uint8, payload []byte) error {
	h.mu.RLock()
	peer := slot.peer
	h.mu.RUnlock()
	if peer == nil {
		// Server hasn't learned client's NAT address yet; drop silently (KCP will retransmit).
		return nil
	}
	seq := slot.seq.Add(1)
	bp := GetBuf()
	pkt := slot.codec.Seal((*bp)[:0], h.outDir, seq, frameType, payload)
	_, err := slot.conn.WriteToUDP(pkt, peer)
	PutBuf(bp)
	if err == nil {
		h.lastTxUnix.Store(time.Now().UnixNano())
		if frameType == FrameKCP || frameType == FrameUDP {
			h.dataBytes.Add(uint64(len(payload)))
		}
	}
	return err
}

// PrepareHopServer opens a new UDP slot on the server side alongside the active slot (make-before-break).
// The active slot keeps transmitting (including FrameHopResp and in-flight KCP) until the client's
// first authenticated STUN/RTP packet arrives on the new slot, at which point it is promoted to active
// and the old slot drains for grace.
func (h *HopConn) PrepareHopServer(conn *net.UDPConn, codec *Codec, grace time.Duration) {
	newSlot := &udpSlot{
		conn:  conn,
		codec: codec,
		done:  make(chan struct{}),
	}
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = conn.Close()
		return
	}
	oldPending := h.pending
	h.pending = newSlot
	h.mu.Unlock()

	if oldPending != nil {
		_ = oldPending.conn.Close()
	}
	go h.readLoop(newSlot)

	// Safety cleanup: if client never switches to newSlot within grace*2, close it so no FD leaks.
	if grace > 0 {
		go func(cand *udpSlot) {
			t := time.NewTimer(grace * 2)
			defer t.Stop()
			select {
			case <-t.C:
				h.mu.Lock()
				if h.pending == cand {
					h.pending = nil
					h.mu.Unlock()
					_ = cand.conn.Close()
					return
				}
				h.mu.Unlock()
			case <-h.closeCh:
				_ = cand.conn.Close()
			}
		}(newSlot)
	}
}

// bindSTUNServerSlot handles an authenticated STUN Binding Request on the server side.
// Prevents STUN replay hijack:
//   - Rejects duplicate txIDs from a different peer address.
//   - Once slot.peer is already bound on an active slot, STUN from a different address is rejected
//     (NAT roaming is allowed only via replay-protected RTP/RTCP packets).
func (h *HopConn) bindSTUNServerSlot(slot *udpSlot, txID [12]byte, addr *net.UDPAddr) bool {
	h.mu.Lock()
	if slot.peer != nil && !udpAddrEqual(slot.peer, addr) {
		h.mu.Unlock()
		return false
	}
	if slot.seenSTUN == nil {
		slot.seenSTUN = make(map[[12]byte]struct{}, 8)
	}
	if _, dup := slot.seenSTUN[txID]; dup {
		// Allow idempotent retransmit ONLY from the already-bound peer address (e.g. if STUN response was lost).
		ok := slot.peer != nil && udpAddrEqual(slot.peer, addr)
		h.mu.Unlock()
		return ok
	}
	if len(slot.seenSTUN) < 64 {
		slot.seenSTUN[txID] = struct{}{}
	}
	if slot.peer == nil {
		slot.peer = addr
	}
	promote := h.pending == slot
	var oldPrev, oldActive *udpSlot
	if promote {
		oldPrev = h.previous
		oldActive = h.active
		h.previous = oldActive
		h.active = slot
		h.pending = nil
	}
	h.mu.Unlock()

	if promote {
		h.retireOldSlots(oldPrev, oldActive)
	}
	return true
}

func udpAddrEqual(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Port == b.Port && a.IP.Equal(b.IP)
}

func (h *HopConn) promotePendingServerSlot(slot *udpSlot, peer *net.UDPAddr) {
	h.mu.Lock()
	slot.peer = peer
	if h.pending != slot {
		h.mu.Unlock()
		return
	}
	oldPrev := h.previous
	oldActive := h.active
	h.previous = oldActive
	h.active = slot
	h.pending = nil
	h.mu.Unlock()

	h.retireOldSlots(oldPrev, oldActive)
}

func (h *HopConn) retireOldSlots(oldPrev, oldActive *udpSlot) {
	if oldPrev != nil {
		_ = oldPrev.conn.Close()
	}
	if oldActive != nil {
		go func(old *udpSlot) {
			t := time.NewTimer(HopGracePeriod)
			defer t.Stop()
			select {
			case <-t.C:
				h.mu.Lock()
				if h.previous == old {
					h.previous = nil
				}
				h.mu.Unlock()
				_ = old.conn.Close()
			case <-h.closeCh:
				_ = old.conn.Close()
			}
		}(oldActive)
	}
}

// HopClient performs a make-before-break hop on the client side:
// 1. Opens new local UDP socket targeting newPeer with newCodec.
// 2. Sends RFC 5389 STUN Binding Request (with MESSAGE-INTEGRITY) and waits for STUN Binding Response.
// 3. Atomically switches active slot to the new slot, keeping old slot draining for grace.
// If the STUN probe fails, the old slot remains untouched and an error is returned.
func (h *HopConn) HopClient(newConn *net.UDPConn, newCodec *Codec, newPeer *net.UDPAddr, probeTimeout, grace time.Duration) error {
	var txID [12]byte
	_, _ = rand.Read(txID[:])
	waiter := &probeWaiter{
		txID: txID,
		ch:   make(chan struct{}, 1),
	}
	h.probeMu.Lock()
	h.probes[newCodec.Epoch] = waiter
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.probes, newCodec.Epoch)
		h.probeMu.Unlock()
	}()

	cand := &udpSlot{
		conn:  newConn,
		codec: newCodec,
		peer:  newPeer,
		done:  make(chan struct{}),
	}
	go h.readLoop(cand)

	stunReq := BuildSTUNBindingRequest(newCodec.STUNKey(), txID)

	// Send STUN Binding Requests with jittered spacing (260..440ms) until authenticated response arrives.
	deadline := time.NewTimer(probeTimeout)
	defer deadline.Stop()
	retry := time.NewTimer(jitterMs(350, 180))
	defer retry.Stop()

	_, _ = cand.conn.WriteToUDP(stunReq, newPeer)
	confirmed := false
	for !confirmed {
		select {
		case <-waiter.ch:
			confirmed = true
		case <-retry.C:
			_, _ = cand.conn.WriteToUDP(stunReq, newPeer)
			retry.Reset(jitterMs(350, 180))
		case <-deadline.C:
			_ = newConn.Close()
			return errors.New("h2u: hop stun probe timed out")
		case <-h.closeCh:
			_ = newConn.Close()
			return net.ErrClosed
		}
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		_ = newConn.Close()
		return net.ErrClosed
	}
	oldPrev := h.previous
	oldActive := h.active
	h.previous = oldActive
	h.active = cand
	h.mu.Unlock()

	if oldPrev != nil {
		_ = oldPrev.conn.Close()
	}

	go func(old *udpSlot) {
		if old == nil {
			return
		}
		t := time.NewTimer(grace)
		defer t.Stop()
		select {
		case <-t.C:
			h.mu.Lock()
			if h.previous == old {
				h.previous = nil
			}
			h.mu.Unlock()
			_ = old.conn.Close()
		case <-h.closeCh:
			_ = old.conn.Close()
		}
	}(oldActive)

	return nil
}

// ProbeInitial sends an RFC 5389 STUN Binding Request on the initial active slot (client side)
// and waits for the server's authenticated STUN Binding Success Response.
func (h *HopConn) ProbeInitial(timeout time.Duration) error {
	h.mu.RLock()
	slot := h.active
	h.mu.RUnlock()
	if slot == nil {
		return net.ErrClosed
	}
	epoch := slot.codec.Epoch
	var txID [12]byte
	_, _ = rand.Read(txID[:])
	waiter := &probeWaiter{
		txID: txID,
		ch:   make(chan struct{}, 1),
	}
	h.probeMu.Lock()
	h.probes[epoch] = waiter
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.probes, epoch)
		h.probeMu.Unlock()
	}()

	stunReq := BuildSTUNBindingRequest(slot.codec.STUNKey(), txID)

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	retry := time.NewTimer(jitterMs(350, 180))
	defer retry.Stop()

	_, _ = slot.conn.WriteToUDP(stunReq, slot.peer)
	for {
		select {
		case <-waiter.ch:
			return nil
		case <-retry.C:
			_, _ = slot.conn.WriteToUDP(stunReq, slot.peer)
			retry.Reset(jitterMs(350, 180))
		case <-deadline.C:
			return errors.New("h2u: initial stun probe timed out")
		case <-h.closeCh:
			return net.ErrClosed
		}
	}
}

func (h *HopConn) readLoop(slot *udpSlot) {
	defer close(slot.done)
	buf := make([]byte, 2048)
	for {
		n, addr, err := slot.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := buf[:n]

		// 1. RFC 5764 / RFC 7983 demux: STUN Binding Request / Response (first 2 bits == 00).
		if IsSTUNPacket(pkt) {
			if h.isServer {
				txID, ok := VerifySTUNBindingRequest(pkt, slot.codec.STUNKey())
				if !ok {
					continue
				}
				if !h.bindSTUNServerSlot(slot, txID, addr) {
					continue
				}
				h.lastRxUnix.Store(time.Now().UnixNano())
				resp := BuildSTUNBindingResponse(slot.codec.STUNKey(), txID, addr)
				_, _ = slot.conn.WriteToUDP(resp, addr)
				h.lastTxUnix.Store(time.Now().UnixNano())
			} else {
				h.probeMu.Lock()
				w := h.probes[slot.codec.Epoch]
				h.probeMu.Unlock()
				if w != nil && VerifySTUNBindingResponse(pkt, slot.codec.STUNKey(), w.txID) {
					h.lastRxUnix.Store(time.Now().UnixNano())
					select {
					case w.ch <- struct{}{}:
					default:
					}
				}
			}
			continue
		}

		// 2. RFC 5761 RTP/RTCP mux: SRTCP-like Sender/Receiver Reports (PT=200/201).
		if IsRTCPPacket(pkt) {
			if err := slot.codec.OpenRTCPInPlace(pkt, h.inDir); err != nil {
				continue
			}
			h.lastRxUnix.Store(time.Now().UnixNano())
			if h.isServer {
				h.promotePendingServerSlot(slot, addr)
			}
			continue
		}

		// 3. RTP-wrapped encrypted H2U frames (KCP, UDP, in-band control).
		ftype, payload, _, err := slot.codec.OpenInPlace(pkt, h.inDir)
		if err != nil {
			// Silently drop unauthenticated / malformed / replayed packets (anti-probing!).
			continue
		}
		h.lastRxUnix.Store(time.Now().UnixNano())

		if h.isServer {
			// Learn/roam client's external NAT IP:port and promote pending hop slot if needed.
			h.promotePendingServerSlot(slot, addr)
		}

		switch ftype {
		case FrameKCP:
			h.dataBytes.Add(uint64(len(payload)))
			cp := make([]byte, len(payload))
			copy(cp, payload)
			select {
			case h.kcpRx <- kcpPacket{data: cp}:
			default:
				// Drop on extreme backpressure; KCP will retransmit.
			}
		case FrameUDP:
			h.dataBytes.Add(uint64(len(payload)))
			cp := make([]byte, len(payload))
			copy(cp, payload)
			select {
			case h.udpRx <- cp:
			default:
			}
		case FrameKeepalive:
			if h.isServer {
				_ = h.sendOnSlot(slot, FrameKeepalive, randomPad())
			}
		case FrameHopProbe:
			if h.isServer {
				_ = h.sendOnSlot(slot, FrameHopProbe, randomPad())
			} else {
				h.probeMu.Lock()
				if w, ok := h.probes[slot.codec.Epoch]; ok {
					select {
					case w.ch <- struct{}{}:
					default:
					}
				}
				h.probeMu.Unlock()
			}
		case FrameHopReq, FrameHopResp, FrameClose:
			h.mu.RLock()
			fn := h.onControl
			h.mu.RUnlock()
			if fn != nil {
				cp := make([]byte, len(payload))
				copy(cp, payload)
				go fn(ftype, cp)
			}
		}
	}
}

// --- net.PacketConn implementation for kcp-go ---

func (h *HopConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		dl, _ := h.readDeadline.Load().(time.Time)
		var timerCh <-chan time.Time
		var timer *time.Timer
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return 0, nil, &timeoutError{}
			}
			timer = time.NewTimer(rem)
			timerCh = timer.C
		}

		select {
		case pkt := <-h.kcpRx:
			if timer != nil {
				timer.Stop()
			}
			n := copy(p, pkt.data)
			return n, VirtualAddr{SessionID: h.sessionID}, nil
		case <-h.closeCh:
			if timer != nil {
				timer.Stop()
			}
			return 0, nil, net.ErrClosed
		case <-timerCh:
			return 0, nil, &timeoutError{}
		}
	}
}

func (h *HopConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if err := h.SendFrame(FrameKCP, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (h *HopConn) Close() error {
	h.closeOnce.Do(func() {
		h.mu.Lock()
		h.closed = true
		a := h.active
		p := h.previous
		pend := h.pending
		h.active = nil
		h.previous = nil
		h.pending = nil
		h.mu.Unlock()
		close(h.closeCh)
		if a != nil {
			_ = a.conn.Close()
		}
		if p != nil {
			_ = p.conn.Close()
		}
		if pend != nil {
			_ = pend.conn.Close()
		}
	})
	return nil
}

func (h *HopConn) LocalAddr() net.Addr                { return VirtualAddr{SessionID: h.sessionID} }
func (h *HopConn) SetDeadline(t time.Time) error      { h.readDeadline.Store(t); return nil }
func (h *HopConn) SetReadDeadline(t time.Time) error  { h.readDeadline.Store(t); return nil }
func (h *HopConn) SetWriteDeadline(t time.Time) error { return nil }

type timeoutError struct{}

func (e *timeoutError) Error() string   { return "i/o timeout" }
func (e *timeoutError) Timeout() bool   { return true }
func (e *timeoutError) Temporary() bool { return true }
