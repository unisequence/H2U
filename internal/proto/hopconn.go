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
	conn  *net.UDPConn
	codec *Codec
	peer  *net.UDPAddr // for client: fixed server UDP addr; for server: learned from peer
	seq   atomic.Uint64
	done  chan struct{}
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
	closed   bool

	// kcpRx feeds FrameKCP payloads to kcp-go's ReadFrom loop.
	kcpRx chan kcpPacket

	// Optional callback for FrameUDP (raw UDP datagram proxying).
	onUDP func(payload []byte)

	// Optional channel notified when a FrameHopProbe arrives for a given epoch.
	probeMu sync.Mutex
	probes  map[uint32]chan struct{}

	readDeadline atomic.Value // time.Time
	lastRxUnix   atomic.Int64
	lastTxUnix   atomic.Int64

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
		probes:    make(map[uint32]chan struct{}),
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
	return h
}

// SetUDPHandler registers a callback for FrameUDP payloads.
func (h *HopConn) SetUDPHandler(fn func(payload []byte)) {
	h.mu.Lock()
	h.onUDP = fn
	h.mu.Unlock()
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
	}
	return err
}

// PrepareHopServer opens a new UDP slot on the server side alongside the active slot (make-before-break).
// Once the client probes or sends data on the new slot, it becomes active and the old slot is retired after grace.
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
	oldPrev := h.previous
	h.previous = h.active
	h.active = newSlot
	h.mu.Unlock()

	if oldPrev != nil {
		_ = oldPrev.conn.Close()
	}
	go h.readLoop(newSlot)

	if grace > 0 {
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
		}(h.previous)
	}
}

// HopClient performs a make-before-break hop on the client side:
// 1. Opens new local UDP socket targeting newPeer with newCodec.
// 2. Sends FrameHopProbe and waits for the server's FrameHopProbe echo (up to probeTimeout).
// 3. Atomically switches active slot to the new slot, keeping old slot draining for grace.
// If the probe fails, the old slot remains untouched and an error is returned.
func (h *HopConn) HopClient(newConn *net.UDPConn, newCodec *Codec, newPeer *net.UDPAddr, probeTimeout, grace time.Duration) error {
	probeCh := make(chan struct{}, 1)
	h.probeMu.Lock()
	h.probes[newCodec.Epoch] = probeCh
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

	// Send probes with jittered spacing (260..440ms) and random padding until echo arrives.
	deadline := time.NewTimer(probeTimeout)
	defer deadline.Stop()
	retry := time.NewTimer(jitterMs(350, 180))
	defer retry.Stop()

	_ = h.sendOnSlot(cand, FrameHopProbe, randomPad())
	confirmed := false
	for !confirmed {
		select {
		case <-probeCh:
			confirmed = true
		case <-retry.C:
			_ = h.sendOnSlot(cand, FrameHopProbe, randomPad())
			retry.Reset(jitterMs(350, 180))
		case <-deadline.C:
			_ = newConn.Close()
			return errors.New("h2u: hop probe timed out")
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

// ProbeInitial sends FrameHopProbe on the initial active slot (client side) and waits for server echo.
func (h *HopConn) ProbeInitial(timeout time.Duration) error {
	h.mu.RLock()
	slot := h.active
	h.mu.RUnlock()
	if slot == nil {
		return net.ErrClosed
	}
	epoch := slot.codec.Epoch
	probeCh := make(chan struct{}, 1)
	h.probeMu.Lock()
	h.probes[epoch] = probeCh
	h.probeMu.Unlock()
	defer func() {
		h.probeMu.Lock()
		delete(h.probes, epoch)
		h.probeMu.Unlock()
	}()

	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	retry := time.NewTimer(jitterMs(350, 180))
	defer retry.Stop()

	_ = h.sendOnSlot(slot, FrameHopProbe, randomPad())
	for {
		select {
		case <-probeCh:
			return nil
		case <-retry.C:
			_ = h.sendOnSlot(slot, FrameHopProbe, randomPad())
			retry.Reset(jitterMs(350, 180))
		case <-deadline.C:
			return errors.New("h2u: initial udp probe timed out")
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
		ftype, payload, _, err := slot.codec.OpenInPlace(buf[:n], h.inDir)
		if err != nil {
			// Silently drop unauthenticated / malformed / replayed packets (anti-probing!).
			continue
		}
		h.lastRxUnix.Store(time.Now().UnixNano())

		if h.isServer {
			// Learn/roam client's external NAT IP:port on any authenticated packet.
			h.mu.Lock()
			slot.peer = addr
			h.mu.Unlock()
		}

		switch ftype {
		case FrameKCP:
			cp := make([]byte, len(payload))
			copy(cp, payload)
			select {
			case h.kcpRx <- kcpPacket{data: cp}:
			default:
				// Drop on extreme backpressure; KCP will retransmit.
			}
		case FrameUDP:
			h.mu.RLock()
			fn := h.onUDP
			h.mu.RUnlock()
			if fn != nil {
				cp := make([]byte, len(payload))
				copy(cp, payload)
				fn(cp)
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
				if ch, ok := h.probes[slot.codec.Epoch]; ok {
					select {
					case ch <- struct{}{}:
					default:
					}
				}
				h.probeMu.Unlock()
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
		h.active = nil
		h.previous = nil
		h.mu.Unlock()
		close(h.closeCh)
		if a != nil {
			_ = a.conn.Close()
		}
		if p != nil {
			_ = p.conn.Close()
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
