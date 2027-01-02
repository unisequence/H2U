package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/unisequence/h2u/internal/proto"
	"github.com/unisequence/h2u/internal/socks5"
	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"golang.org/x/net/http2"
)

// Config holds H2U client configuration.
type Config struct {
	ServerURL     string `json:"server_url"`     // e.g. "https://example.com:443" or "http://127.0.0.1:18443" (h2c)
	ServerUDPAddr string `json:"server_udp_ip"`  // optional override if UDP IP differs from ServerURL host
	SNI           string `json:"sni"`            // optional TLS ServerName override
	Fingerprint   string `json:"fingerprint"`    // "auto" (firefox->safari->ios->native), "firefox", "safari", "ios", "native" (compact X25519)
	Insecure      bool   `json:"insecure"`       // skip TLS cert verification (for local self-signed tests)
	H2C           bool   `json:"h2c"`            // plain HTTP/2 cleartext (for localhost tests)
	PSK           string `json:"psk"`            // pre-shared secret token
	Listen        string `json:"listen"`         // local SOCKS5 address, e.g. "127.0.0.1:10808"
	ForceFallback bool   `json:"force_fallback"` // force HTTP/2 fallback (skip UDP, useful for testing)
	HopMinSec     int    `json:"hop_min_sec"`    // override server hop interval (0 = use server default)
	HopMaxSec     int    `json:"hop_max_sec"`
	HopMB         int    `json:"hop_mb"`         // also hop after transferring N MiB (0 = default 500, < 0 = disabled)
	KCPWindow     int    `json:"kcp_wnd"`        // KCP send/recv window in packets (0 = 1024)
	DataShards    int    `json:"data_shards"`    // optional FEC data shards (must match server)
	ParityShards  int    `json:"parity_shards"`  // optional FEC parity shards (must match server)
}

type udpRecvItem struct {
	host string
	port uint16
	data []byte
}

// Client manages the H2U session (UDP fast path + port hopping + HTTP/2 fallback) and local SOCKS5 server.
type Client struct {
	cfg        Config
	httpClient *http.Client
	serverHost string

	mu          sync.RWMutex
	reconnectMu sync.Mutex
	mode        string // "udp" or "h2"
	sessionID  uint32
	epoch      uint32
	pt         uint8
	hopConn    *proto.HopConn
	smuxSess   *smux.Session
	hopMinSec  int
	hopMaxSec  int
	cancelLoop context.CancelFunc

	udpFlowSeq atomic.Uint32
	udpMu      sync.RWMutex
	udpFlows   map[uint32]chan udpRecvItem

	hopMu     sync.Mutex
	hopRespMu sync.Mutex
	hopRespCh chan proto.HopResponse

	socksSrv *socks5.Server
	closed   bool
}

// New creates a new H2U Client.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.ServerURL)
	if err != nil {
		return nil, fmt.Errorf("invalid server_url: %w", err)
	}
	host := cfg.ServerUDPAddr
	if host == "" {
		host = u.Hostname()
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:10808"
	}
	if cfg.KCPWindow <= 0 {
		cfg.KCPWindow = 1024
	}
	if cfg.HopMB == 0 {
		cfg.HopMB = 500
	}

	var tr http.RoundTripper
	if cfg.H2C {
		tr = &http2.Transport{
			AllowHTTP: true,
			DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, network, addr)
			},
		}
	} else {
		td := newTLSDialer(cfg.SNI, cfg.Insecure, cfg.Fingerprint)
		tr = &http2.Transport{
			DialTLSContext: td.DialTLSContext,
		}
	}

	c := &Client{
		cfg:        cfg,
		serverHost: host,
		httpClient: &http.Client{Transport: tr},
		udpFlows:   make(map[uint32]chan udpRecvItem),
	}
	return c, nil
}

// Start connects the H2U transport and starts the local SOCKS5 server (TCP + UDP).
func (c *Client) Start() error {
	if err := c.connect(); err != nil {
		return err
	}
	c.socksSrv = &socks5.Server{
		Addr:    c.cfg.Listen,
		Dial:    c.DialTarget,
		OpenUDP: c.OpenUDP,
	}
	return c.socksSrv.ListenAndServe()
}

// ConnectOnly establishes the H2U transport without starting SOCKS5 (useful for tests).
func (c *Client) ConnectOnly() error {
	return c.connect()
}

// Mode returns the currently active transport mode ("udp" or "h2").
func (c *Client) Mode() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.mode
}

// CurrentEpoch returns the active UDP epoch (increments on every successful port hop).
func (c *Client) CurrentEpoch() uint32 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.epoch
}

// Close tears down SOCKS5 and the active H2U transport.
func (c *Client) Close() error {
	c.mu.Lock()
	c.closed = true
	cancel := c.cancelLoop
	sid := c.sessionID
	sess := c.smuxSess
	hc := c.hopConn
	c.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if hc != nil {
		// Close session in-band over UDP so no TCP :443 traffic is generated on shutdown.
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], sid)
		_ = hc.SendFrame(proto.FrameClose, buf[:])
		time.Sleep(20 * time.Millisecond)
		_ = hc.SendFrame(proto.FrameClose, buf[:])
	} else if sid != 0 {
		_ = c.postClose(sid)
	}
	if sess != nil {
		_ = sess.Close()
	}
	if hc != nil {
		_ = hc.Close()
	}
	if c.socksSrv != nil {
		return c.socksSrv.Close()
	}
	return nil
}

func (c *Client) connect() error {
	if !c.cfg.ForceFallback {
		if err := c.connectUDP(); err == nil {
			return nil
		} else {
			log.Printf("[client] UDP setup failed (%v), falling back to HTTP/2 stream", err)
		}
	}
	return c.connectH2Fallback()
}

func (c *Client) onServerUDPFrame(payload []byte) {
	flowID, host, port, data, err := proto.DecodeUDPFrame(payload)
	if err != nil {
		return
	}
	c.udpMu.RLock()
	ch, ok := c.udpFlows[flowID]
	c.udpMu.RUnlock()
	if !ok {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	select {
	case ch <- udpRecvItem{host: host, port: port, data: cp}:
	default:
	}
}

func (c *Client) connectUDP() error {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	reqBody, _ := json.Marshal(proto.SessionRequest{ClientNonce: hex.EncodeToString(nonce)})

	req, err := http.NewRequest(http.MethodPost, c.cfg.ServerURL+proto.PathSession, bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(proto.HeaderAuth, c.cfg.PSK)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	resp, err := c.httpClient.Do(req.WithContext(ctx))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("session endpoint returned %d", resp.StatusCode)
	}

	var sr proto.SessionResponse
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		return err
	}
	key, err := base64.StdEncoding.DecodeString(sr.KeyB64)
	if err != nil {
		return err
	}

	udpAddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", c.serverHost, sr.UDPPort))
	if err != nil {
		return err
	}
	localUDP, err := net.ListenUDP("udp", nil)
	if err != nil {
		return err
	}
	_ = localUDP.SetReadBuffer(8 * 1024 * 1024)
	_ = localUDP.SetWriteBuffer(8 * 1024 * 1024)

	codec, err := proto.NewCodec(sr.SessionID, sr.Epoch, sr.PayloadType, key)
	if err != nil {
		_ = localUDP.Close()
		return err
	}

	hopConn := proto.NewHopConn(sr.SessionID, false, localUDP, codec, udpAddr)
	hopConn.SetUDPHandler(c.onServerUDPFrame)
	hopConn.SetControlHandler(c.onServerControlFrame)
	if err := hopConn.ProbeInitial(proto.UDPProbeTimeout); err != nil {
		_ = hopConn.Close()
		_ = c.postClose(sr.SessionID)
		return err
	}
	// Close idle HTTP/2 control connection once UDP is established (stays silent for the session lifetime).
	c.httpClient.CloseIdleConnections()

	kcpSess, err := kcp.NewConn2(proto.VirtualAddr{SessionID: sr.SessionID}, nil, c.cfg.DataShards, c.cfg.ParityShards, hopConn)
	if err != nil {
		_ = hopConn.Close()
		_ = c.postClose(sr.SessionID)
		return err
	}
	proto.TuneKCP(kcpSess, c.cfg.KCPWindow)

	smuxSess, err := smux.Client(kcpSess, proto.SmuxConfig())
	if err != nil {
		_ = kcpSess.Close()
		_ = hopConn.Close()
		_ = c.postClose(sr.SessionID)
		return err
	}

	hopMin, hopMax := sr.HopMinSec, sr.HopMaxSec
	if c.cfg.HopMinSec > 0 {
		hopMin = c.cfg.HopMinSec
	}
	if c.cfg.HopMaxSec > 0 {
		hopMax = c.cfg.HopMaxSec
	}
	if hopMax < hopMin {
		hopMax = hopMin
	}

	loopCtx, loopCancel := context.WithCancel(context.Background())

	c.mu.Lock()
	oldCancel := c.cancelLoop
	oldSmux := c.smuxSess
	oldHop := c.hopConn
	c.mode = "udp"
	c.sessionID = sr.SessionID
	c.epoch = sr.Epoch
	c.pt = sr.PayloadType
	c.hopConn = hopConn
	c.smuxSess = smuxSess
	c.hopMinSec = hopMin
	c.hopMaxSec = hopMax
	c.cancelLoop = loopCancel
	c.mu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}
	if oldSmux != nil {
		_ = oldSmux.Close()
	}
	if oldHop != nil {
		_ = oldHop.Close()
	}

	log.Printf("[client] UDP connected: session=%08x udp=%s pt=0x%02x hop=%d-%ds kcp_wnd=%d", sr.SessionID, udpAddr, sr.PayloadType, hopMin, hopMax, c.cfg.KCPWindow)
	go c.udpMaintenanceLoop(loopCtx, sr.SessionID, hopConn, smuxSess, hopMin, hopMax)
	return nil
}

func (c *Client) connectH2Fallback() error {
	pr, pw := io.Pipe()
	reqCtx, reqCancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, c.cfg.ServerURL+proto.PathStream, pr)
	if err != nil {
		reqCancel()
		_ = pr.Close()
		_ = pw.Close()
		return err
	}
	req.Header.Set(proto.HeaderAuth, c.cfg.PSK)
	req.Header.Set("Content-Type", "application/octet-stream")

	// Guard response-header wait with a 10s timeout so reconnectMu can never deadlock on a stalled proxy,
	// while keeping the stream context alive once 200 OK headers arrive.
	hdrTimer := time.AfterFunc(10*time.Second, reqCancel)
	resp, err := c.httpClient.Do(req)
	hdrTimer.Stop()
	if err != nil {
		reqCancel()
		_ = pr.Close()
		_ = pw.Close()
		return err
	}
	if resp.StatusCode != http.StatusOK {
		reqCancel()
		_ = resp.Body.Close()
		_ = pr.Close()
		_ = pw.Close()
		return fmt.Errorf("h2 fallback endpoint returned %d", resp.StatusCode)
	}

	conn := proto.NewH2StreamConn(resp.Body, pw, nil, func() error {
		reqCancel()
		return pw.Close()
	})
	smuxSess, err := smux.Client(conn, proto.SmuxConfig())
	if err != nil {
		_ = conn.Close()
		return err
	}

	loopCtx, loopCancel := context.WithCancel(context.Background())

	c.mu.Lock()
	oldCancel := c.cancelLoop
	oldSmux := c.smuxSess
	oldHop := c.hopConn
	c.mode = "h2"
	c.sessionID = 0
	c.epoch = 0
	c.hopConn = nil
	c.smuxSess = smuxSess
	c.cancelLoop = loopCancel
	c.mu.Unlock()

	if oldCancel != nil {
		oldCancel()
	}
	if oldSmux != nil {
		_ = oldSmux.Close()
	}
	if oldHop != nil {
		_ = oldHop.Close()
	}

	log.Printf("[client] HTTP/2 fallback stream connected (%s)", c.cfg.ServerURL)
	if !c.cfg.ForceFallback {
		go c.h2RecoveryLoop(loopCtx)
	}
	return nil
}

// h2RecoveryLoop periodically attempts to upgrade back from HTTP/2 fallback to fast UDP
// with exponential backoff (30s -> 60s -> 2m -> 5m).
func (c *Client) h2RecoveryLoop(ctx context.Context) {
	wait := proto.FallbackRetryInit
	for {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
			c.mu.RLock()
			closed := c.closed
			mode := c.mode
			c.mu.RUnlock()
			if closed || mode == "udp" {
				return
			}
			c.reconnectMu.Lock()
			c.mu.RLock()
			stillFallback := !c.closed && c.mode != "udp"
			c.mu.RUnlock()
			var recErr error
			if stillFallback {
				recErr = c.connectUDP()
			}
			c.reconnectMu.Unlock()
			if stillFallback && recErr == nil {
				log.Printf("[client] recovered from HTTP/2 fallback back to UDP")
				return
			}
			wait *= 2
			if wait > proto.FallbackRetryMax {
				wait = proto.FallbackRetryMax
			}
		}
	}
}

func (c *Client) onServerControlFrame(frameType uint8, payload []byte) {
	if frameType != proto.FrameHopResp {
		return
	}
	var hr proto.HopResponse
	if err := json.Unmarshal(payload, &hr); err != nil {
		return
	}
	c.hopRespMu.Lock()
	ch := c.hopRespCh
	c.hopRespMu.Unlock()
	if ch != nil {
		select {
		case ch <- hr:
		default:
		}
	}
}

func (c *Client) requestHopInBand(hc *proto.HopConn, epoch uint32) (proto.HopResponse, error) {
	ch := make(chan proto.HopResponse, 1)
	c.hopRespMu.Lock()
	c.hopRespCh = ch
	c.hopRespMu.Unlock()
	defer func() {
		c.hopRespMu.Lock()
		if c.hopRespCh == ch {
			c.hopRespCh = nil
		}
		c.hopRespMu.Unlock()
	}()

	var req [4]byte
	binary.BigEndian.PutUint32(req[:], epoch)
	_ = hc.SendFrame(proto.FrameHopReq, req[:])

	deadline := time.NewTimer(2500 * time.Millisecond)
	defer deadline.Stop()
	retry := time.NewTicker(350 * time.Millisecond)
	defer retry.Stop()

	for {
		select {
		case hr := <-ch:
			return hr, nil
		case <-retry.C:
			_ = hc.SendFrame(proto.FrameHopReq, req[:])
		case <-deadline.C:
			return proto.HopResponse{}, errors.New("in-band hop timed out")
		}
	}
}

// ForceHop triggers an immediate make-before-break UDP port & key hop.
// Negotiates in-band over the active UDP tunnel (zero HTTP/2 traffic); falls back to HTTP/2 /hop only on timeout.
func (c *Client) ForceHop() error {
	c.hopMu.Lock()
	defer c.hopMu.Unlock()

	c.mu.RLock()
	mode := c.mode
	sid := c.sessionID
	epoch := c.epoch
	pt := c.pt
	hc := c.hopConn
	c.mu.RUnlock()

	if mode != "udp" || hc == nil {
		return errors.New("h2u: not in udp mode")
	}

	hr, err := c.requestHopInBand(hc, epoch)
	if err != nil {
		// Fallback to HTTP/2 /hop (e.g. if server restarted and dropped UDP state).
		reqBody, _ := json.Marshal(proto.HopRequest{SessionID: sid, Epoch: epoch})
		req, rerr := http.NewRequest(http.MethodPost, c.cfg.ServerURL+proto.PathHop, bytes.NewReader(reqBody))
		if rerr != nil {
			return rerr
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(proto.HeaderAuth, c.cfg.PSK)

		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		resp, derr := c.httpClient.Do(req.WithContext(ctx))
		if derr != nil {
			return derr
		}
		defer resp.Body.Close()
		defer c.httpClient.CloseIdleConnections()
		if resp.StatusCode == http.StatusGone {
			log.Printf("[client] hop returned 410 Gone (server restarted?), reconnecting session")
			c.mu.RLock()
			curSess := c.smuxSess
			c.mu.RUnlock()
			_ = c.reconnectIfSame(curSess)
			return nil
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("hop endpoint returned %d", resp.StatusCode)
		}
		if derr := json.NewDecoder(resp.Body).Decode(&hr); derr != nil {
			return derr
		}
	}
	newKey, err := base64.StdEncoding.DecodeString(hr.KeyB64)
	if err != nil {
		return err
	}
	newPeer, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", c.serverHost, hr.UDPPort))
	if err != nil {
		return err
	}
	newLocal, err := net.ListenUDP("udp", nil)
	if err != nil {
		return err
	}
	_ = newLocal.SetReadBuffer(8 * 1024 * 1024)
	_ = newLocal.SetWriteBuffer(8 * 1024 * 1024)

	wireSSRC := hr.WireSSRC
	if wireSSRC == 0 {
		wireSSRC = sid
	}
	newPT := hr.PayloadType
	if newPT == 0 {
		newPT = pt
	}
	newCodec, err := proto.NewCodec(wireSSRC, hr.Epoch, newPT, newKey)
	if err != nil {
		_ = newLocal.Close()
		return err
	}

	grace := time.Duration(hr.GraceSec) * time.Second
	if grace <= 0 {
		grace = proto.HopGracePeriod
	}
	if err := hc.HopClient(newLocal, newCodec, newPeer, proto.UDPProbeTimeout, grace); err != nil {
		return err
	}

	c.mu.Lock()
	if c.sessionID == sid {
		c.epoch = hr.Epoch
		c.pt = newPT
	}
	c.mu.Unlock()
	hc.ResetDataBytes()

	log.Printf("[client] hopped seamlessly -> epoch=%d udp=%s ssrc=%08x pt=0x%02x", hr.Epoch, newPeer, wireSSRC, newPT)
	return nil
}

func (c *Client) udpMaintenanceLoop(ctx context.Context, sid uint32, hc *proto.HopConn, sess *smux.Session, hopMin, hopMax int) {
	// Periodic RFC 5761 RTCP Receiver Report (every 3..6s, even under load, matching WebRTC RTP/RTCP mux).
	rtcpTimer := time.NewTimer(randDuration(3*time.Second, 6*time.Second))
	defer rtcpTimer.Stop()

	hopTimer := time.NewTimer(randDuration(time.Duration(hopMin)*time.Second, time.Duration(hopMax)*time.Second))
	defer hopTimer.Stop()

	// Volume-based hop threshold (jittered +-20% around HopMB so transfers don't hop on exact byte multiples).
	nextHopBytes := func() uint64 {
		if c.cfg.HopMB <= 0 {
			return 0
		}
		base := uint64(c.cfg.HopMB) * 1024 * 1024
		span := base / 5
		if span == 0 {
			return base
		}
		return base - span + uint64(randDuration(0, time.Duration(2*span)))
	}
	volLimit := nextHopBytes()

	for {
		select {
		case <-ctx.Done():
			return
		case <-rtcpTimer.C:
			_ = hc.SendRTCP()
			// Check volume-based hop trigger on every RTCP tick (every 3..6s).
			if volLimit > 0 && hc.DataBytes() >= volLimit {
				if err := c.ForceHop(); err != nil {
					log.Printf("[client] volume hop failed: %v", err)
				} else {
					volLimit = nextHopBytes()
					hopTimer.Reset(randDuration(time.Duration(hopMin)*time.Second, time.Duration(hopMax)*time.Second))
				}
			}
			rtcpTimer.Reset(randDuration(3*time.Second, 6*time.Second))
		case <-hopTimer.C:
			// Skip idle hops when almost no payload moved (< 64 KiB) so idle tunnels stay quiet in NetFlow.
			if hc.DataBytes() >= 64*1024 {
				if err := c.ForceHop(); err != nil {
					log.Printf("[client] scheduled hop failed: %v", err)
				} else {
					volLimit = nextHopBytes()
				}
			}
			hopTimer.Reset(randDuration(time.Duration(hopMin)*time.Second, time.Duration(hopMax)*time.Second))
		case <-sess.CloseChan():
			c.reconnectMu.Lock()
			c.mu.RLock()
			closed := c.closed
			same := c.sessionID == sid && c.smuxSess == sess
			c.mu.RUnlock()
			if !closed && same {
				log.Printf("[client] UDP smux closed, switching to HTTP/2 fallback")
				_ = c.connectH2Fallback()
			}
			c.reconnectMu.Unlock()
			return
		}
	}
}

func (c *Client) postClose(sid uint32) error {
	reqBody, _ := json.Marshal(proto.CloseRequest{SessionID: sid})
	req, err := http.NewRequest(http.MethodPost, c.cfg.ServerURL+proto.PathClose, bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(proto.HeaderAuth, c.cfg.PSK)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	resp, err := c.httpClient.Do(req.WithContext(ctx))
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// reconnectIfSame serializes transport reconnects (prevents thundering herd across concurrent SOCKS5 dials).
// If another goroutine already replaced failedSess, it returns nil immediately without reconnecting again.
func (c *Client) reconnectIfSame(failedSess *smux.Session) error {
	c.reconnectMu.Lock()
	defer c.reconnectMu.Unlock()

	c.mu.RLock()
	cur := c.smuxSess
	c.mu.RUnlock()
	if cur != nil && cur != failedSess && !cur.IsClosed() {
		return nil
	}

	c.mu.Lock()
	if c.cancelLoop != nil {
		c.cancelLoop()
		c.cancelLoop = nil
	}
	c.mu.Unlock()
	if failedSess != nil {
		_ = failedSess.Close()
	}
	return c.connect()
}

// DialTarget opens a proxied TCP stream to host:port over the active transport (UDP-KCP or HTTP/2 fallback).
// Only reconnects the transport when the underlying smux session is actually broken, never on single-target timeouts.
func (c *Client) DialTarget(host string, port uint16) (net.Conn, error) {
	for attempt := 0; attempt < 2; attempt++ {
		sess, err := c.activeSmux()
		if err != nil {
			return nil, err
		}

		stream, err := c.dialOnSmux(sess, host, port)
		if err == nil {
			return stream, nil
		}
		// If remote server explicitly replied "dial failed" (0x01), the tunnel itself is healthy.
		if errors.Is(err, errRemoteDialFailed) {
			return nil, err
		}
		if attempt == 0 {
			// Reconnect transport only if smux itself is dead or stalled on a dead session.
			if sess.IsClosed() || isNetTimeout(err) {
				log.Printf("[client] transport error (%v), reconnecting...", err)
				if rerr := c.reconnectIfSame(sess); rerr != nil {
					return nil, rerr
				}
				continue
			}
			// If another goroutine already swapped the session while our dial was in flight,
			// retry once on the new session without tearing anything down.
			c.mu.RLock()
			cur := c.smuxSess
			c.mu.RUnlock()
			if cur != nil && cur != sess && !cur.IsClosed() {
				continue
			}
		}
		return nil, err
	}
	return nil, errors.New("h2u: dial failed")
}

var errRemoteDialFailed = errors.New("remote dial failed")

func isNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (c *Client) dialOnSmux(sess *smux.Session, host string, port uint16) (net.Conn, error) {
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, err
	}
	// Must be > server's 6s net.DialTimeout so a slow/dead remote target returns 0x01
	// instead of falsely looking like a dead tunnel.
	_ = stream.SetDeadline(time.Now().Add(9 * time.Second))
	if _, err := stream.Write([]byte{proto.StreamKindTCP}); err != nil {
		_ = stream.Close()
		return nil, err
	}
	if err := proto.WriteAddr(stream, host, port); err != nil {
		_ = stream.Close()
		return nil, err
	}
	var status [1]byte
	if _, err := io.ReadFull(stream, status[:]); err != nil {
		_ = stream.Close()
		return nil, err
	}
	_ = stream.SetDeadline(time.Time{})
	if status[0] != 0x00 {
		_ = stream.Close()
		return nil, fmt.Errorf("%w for %s:%d", errRemoteDialFailed, host, port)
	}
	return stream, nil
}

func (c *Client) activeSmux() (*smux.Session, error) {
	c.mu.RLock()
	sess := c.smuxSess
	c.mu.RUnlock()
	if sess == nil || sess.IsClosed() {
		if err := c.reconnectIfSame(sess); err != nil {
			return nil, err
		}
		c.mu.RLock()
		sess = c.smuxSess
		c.mu.RUnlock()
	}
	if sess == nil {
		return nil, errors.New("h2u: no active session")
	}
	return sess, nil
}

// OpenUDP opens a proxied UDP session: raw zero-overhead FrameUDP over HopConn when in UDP mode,
// or a length-prefixed smux stream when in HTTP/2 fallback mode.
func (c *Client) OpenUDP() (socks5.UDPSession, error) {
	c.mu.RLock()
	mode := c.mode
	hc := c.hopConn
	c.mu.RUnlock()

	if mode == "udp" && hc != nil {
		fid := c.udpFlowSeq.Add(1)
		ch := make(chan udpRecvItem, 128)
		c.udpMu.Lock()
		c.udpFlows[fid] = ch
		c.udpMu.Unlock()
		return &rawUDPSession{
			cli:    c,
			flowID: fid,
			rx:     ch,
			done:   make(chan struct{}),
		}, nil
	}

	// HTTP/2 fallback UDP over smux stream
	sess, err := c.activeSmux()
	if err != nil {
		return nil, err
	}
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, err
	}
	if _, err := stream.Write([]byte{proto.StreamKindUDP}); err != nil {
		_ = stream.Close()
		return nil, err
	}
	return &streamUDPSession{stream: stream}, nil
}

type rawUDPSession struct {
	cli    *Client
	flowID uint32
	rx     chan udpRecvItem
	once   sync.Once
	done   chan struct{}
}

func (u *rawUDPSession) Send(host string, port uint16, payload []byte) error {
	u.cli.mu.RLock()
	hc := u.cli.hopConn
	u.cli.mu.RUnlock()
	if hc == nil {
		return net.ErrClosed
	}
	frame, err := proto.EncodeUDPFrame(make([]byte, 0, 64+len(payload)), u.flowID, host, port, payload)
	if err != nil {
		return err
	}
	return hc.SendFrame(proto.FrameUDP, frame)
}

func (u *rawUDPSession) Recv() (string, uint16, []byte, error) {
	select {
	case item := <-u.rx:
		return item.host, item.port, item.data, nil
	case <-u.done:
		return "", 0, nil, net.ErrClosed
	}
}

func (u *rawUDPSession) Close() error {
	u.once.Do(func() {
		u.cli.udpMu.Lock()
		delete(u.cli.udpFlows, u.flowID)
		u.cli.udpMu.Unlock()
		close(u.done)
	})
	return nil
}

type streamUDPSession struct {
	stream *smux.Stream
	wmu    sync.Mutex
}

func (u *streamUDPSession) Send(host string, port uint16, payload []byte) error {
	pkt, err := proto.EncodeAddr(make([]byte, 2, 64+len(payload)), host, port)
	if err != nil {
		return err
	}
	pkt = append(pkt, payload...)
	binary.BigEndian.PutUint16(pkt[0:2], uint16(len(pkt)-2))
	u.wmu.Lock()
	_, err = u.stream.Write(pkt)
	u.wmu.Unlock()
	return err
}

func (u *streamUDPSession) Recv() (string, uint16, []byte, error) {
	var lenBuf [2]byte
	if _, err := io.ReadFull(u.stream, lenBuf[:]); err != nil {
		return "", 0, nil, err
	}
	l := int(binary.BigEndian.Uint16(lenBuf[:]))
	if l == 0 || l > 4096 {
		return "", 0, nil, proto.ErrShortPacket
	}
	pkt := make([]byte, l)
	if _, err := io.ReadFull(u.stream, pkt); err != nil {
		return "", 0, nil, err
	}
	host, port, n, err := proto.DecodeAddr(pkt)
	if err != nil {
		return "", 0, nil, err
	}
	return host, port, pkt[n:], nil
}

func (u *streamUDPSession) Close() error {
	return u.stream.Close()
}

func randDuration(min, max time.Duration) time.Duration {
	if max <= min {
		return min
	}
	diff := int64(max - min)
	n, err := rand.Int(rand.Reader, big.NewInt(diff))
	if err != nil {
		return min
	}
	return min + time.Duration(n.Int64())
}
