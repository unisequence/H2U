package server

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/unisequence/h2u/internal/proto"
	"github.com/unisequence/h2u/internal/socks5"
	"github.com/xtaci/kcp-go/v5"
	"github.com/xtaci/smux"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

// UserConfig defines a named client token and optional concurrent session limit.
type UserConfig struct {
	Token       string `json:"token"`
	MaxSessions int    `json:"max_sessions,omitempty"` // 0 = unlimited
}

// Config holds H2U server configuration.
type Config struct {
	Listen       string                `json:"listen"`               // e.g. "127.0.0.1:18443" (h2c behind nginx) or ":443" (direct TLS)
	H2C          bool                  `json:"h2c"`                  // true when behind nginx reverse proxy
	CertFile     string                `json:"cert_file"`            // required if H2C == false
	KeyFile      string                `json:"key_file"`             // required if H2C == false
	PSK          string                `json:"psk"`                  // legacy single pre-shared secret token
	Users        map[string]UserConfig `json:"users,omitempty"`      // multi-user map: name -> {token, max_sessions}
	UsersFile    string                `json:"users_file,omitempty"` // optional external JSON file of users (hot-reloaded on SIGHUP)
	UDPBindIP    string                `json:"udp_bind_ip"`          // e.g. "0.0.0.0" or "127.0.0.1"
	UDPPortMin   int                   `json:"udp_port_min"`
	UDPPortMax   int                   `json:"udp_port_max"`
	HopMinSec    int                   `json:"hop_min_sec"`
	HopMaxSec    int                   `json:"hop_max_sec"`
	KCPWindow    int                   `json:"kcp_wnd"`       // KCP send/recv window in packets (0 = 1024)
	DataShards   int                   `json:"data_shards"`   // optional Reed-Solomon FEC data shards (0 = disabled)
	ParityShards int                   `json:"parity_shards"` // optional Reed-Solomon FEC parity shards (0 = disabled)
}

const maxUDPFlowsPerSession = 256

type udpOutItem struct {
	host string
	port uint16
	data []byte
}

type udpFlow struct {
	conn     *net.UDPConn
	txCh     chan udpOutItem
	done     chan struct{}
	lastUsed time.Time
}

type activeSession struct {
	id              uint32
	user            string
	createdAt       time.Time
	pt              uint8
	epoch           uint32
	hopConn         *proto.HopConn
	kcpListener     *kcp.Listener
	smuxSess        *smux.Session
	mu              sync.Mutex
	udpFlows        map[uint32]*udpFlow
	lastHopReqEpoch uint32
	lastHopResp     proto.HopResponse
	closed          bool
}

func (s *activeSession) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	flows := s.udpFlows
	s.udpFlows = nil
	s.mu.Unlock()

	for _, f := range flows {
		_ = f.conn.Close()
	}
	if s.smuxSess != nil {
		_ = s.smuxSess.Close()
	}
	if s.kcpListener != nil {
		_ = s.kcpListener.Close()
	}
	if s.hopConn != nil {
		_ = s.hopConn.Close()
	}
}

// handleUDPDatagram enqueues an incoming FrameUDP datagram onto its per-flow FIFO worker
// (avoiding cross-flow DNS blocking while preserving datagram order per flow).
func (s *activeSession) handleUDPDatagram(payload []byte) {
	flowID, host, port, data, err := proto.DecodeUDPFrame(payload)
	if err != nil {
		return
	}
	cp := make([]byte, len(data))
	copy(cp, data)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if s.udpFlows == nil {
		s.udpFlows = make(map[uint32]*udpFlow)
	}
	fl, ok := s.udpFlows[flowID]
	if !ok {
		if len(s.udpFlows) >= maxUDPFlowsPerSession {
			s.mu.Unlock()
			return
		}
		c, err := net.ListenUDP("udp", nil)
		if err != nil {
			s.mu.Unlock()
			return
		}
		fl = &udpFlow{
			conn:     c,
			txCh:     make(chan udpOutItem, 64),
			done:     make(chan struct{}),
			lastUsed: time.Now(),
		}
		s.udpFlows[flowID] = fl
		go s.writeUDPFlow(fl)
		go s.readUDPFlow(flowID, fl)
	} else {
		fl.lastUsed = time.Now()
	}
	s.mu.Unlock()

	select {
	case fl.txCh <- udpOutItem{host: host, port: port, data: cp}:
	default:
	}
}

func (s *activeSession) writeUDPFlow(fl *udpFlow) {
	cache := make(map[string]*net.UDPAddr, 4)
	for {
		select {
		case <-fl.done:
			return
		case item := <-fl.txCh:
			target := socks5.FormatHostPort(item.host, item.port)
			dstAddr, ok := cache[target]
			if !ok {
				var err error
				dstAddr, err = net.ResolveUDPAddr("udp", target)
				if err != nil {
					continue
				}
				if len(cache) < 64 {
					cache[target] = dstAddr
				}
			}
			_, _ = fl.conn.WriteToUDP(item.data, dstAddr)
		}
	}
}

func (s *activeSession) readUDPFlow(flowID uint32, fl *udpFlow) {
	defer func() {
		close(fl.done)
		_ = fl.conn.Close()
		s.mu.Lock()
		if s.udpFlows != nil && s.udpFlows[flowID] == fl {
			delete(s.udpFlows, flowID)
		}
		s.mu.Unlock()
	}()

	buf := make([]byte, 2048)
	for {
		_ = fl.conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		n, src, err := fl.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		frame, err := proto.EncodeUDPFrame(make([]byte, 0, 64+n), flowID, src.IP.String(), uint16(src.Port), buf[:n])
		if err != nil {
			continue
		}
		if err := s.hopConn.SendFrame(proto.FrameUDP, frame); err != nil {
			return
		}
	}
}

// Server implements the H2U control plane (HTTP/2), zero-handshake UDP data plane, and HTTP/2 fallback.
type authEntry struct {
	name        string
	token       string
	maxSessions int
}

type Server struct {
	cfg      Config
	mu       sync.Mutex
	sessions map[uint32]*activeSession
	h2Active map[string]int
	authMu   sync.RWMutex
	users    []authEntry
	httpSrv  *http.Server
}

// New creates a new H2U Server.
func New(cfg Config) *Server {
	if cfg.UDPBindIP == "" {
		cfg.UDPBindIP = "0.0.0.0"
	}
	if cfg.UDPPortMin <= 0 {
		cfg.UDPPortMin = 30000
	}
	if cfg.UDPPortMax <= cfg.UDPPortMin {
		cfg.UDPPortMax = cfg.UDPPortMin + 10000
	}
	if cfg.HopMinSec <= 0 {
		cfg.HopMinSec = 1800
	}
	if cfg.HopMaxSec <= cfg.HopMinSec {
		cfg.HopMaxSec = cfg.HopMinSec + 1800
	}
	if cfg.KCPWindow <= 0 {
		cfg.KCPWindow = 1024
	}
	s := &Server{
		cfg:      cfg,
		sessions: make(map[uint32]*activeSession),
		h2Active: make(map[string]int),
	}
	s.setUsersLocked(buildAuthList(cfg.PSK, cfg.Users, cfg.UsersFile))
	return s
}

func buildAuthList(psk string, inline map[string]UserConfig, usersFile string) []authEntry {
	merged := make(map[string]UserConfig, len(inline)+1)
	for name, uc := range inline {
		if uc.Token != "" {
			merged[name] = uc
		}
	}
	if usersFile != "" {
		if data, err := os.ReadFile(usersFile); err == nil {
			var fileUsers map[string]UserConfig
			if err := json.Unmarshal(data, &fileUsers); err == nil {
				for name, uc := range fileUsers {
					if uc.Token != "" {
						merged[name] = uc
					}
				}
			}
		}
	}
	if psk != "" {
		if _, exists := merged["default"]; !exists {
			merged["default"] = UserConfig{Token: psk}
		}
	}
	out := make([]authEntry, 0, len(merged))
	for name, uc := range merged {
		out = append(out, authEntry{name: name, token: uc.Token, maxSessions: uc.MaxSessions})
	}
	return out
}

func (s *Server) setUsersLocked(list []authEntry) {
	s.authMu.Lock()
	s.users = list
	s.authMu.Unlock()
}

// ReloadUsers reloads user tokens from UsersFile (or configPath) on SIGHUP and closes sessions
// belonging to removed/revoked users without interrupting active valid sessions.
func (s *Server) ReloadUsers(configPath string) error {
	psk := s.cfg.PSK
	inline := s.cfg.Users
	usersFile := s.cfg.UsersFile
	if configPath != "" {
		data, err := os.ReadFile(configPath)
		if err != nil {
			return err
		}
		var newCfg Config
		if err := json.Unmarshal(data, &newCfg); err != nil {
			return err
		}
		psk = newCfg.PSK
		inline = newCfg.Users
		usersFile = newCfg.UsersFile
	}
	newList := buildAuthList(psk, inline, usersFile)
	s.setUsersLocked(newList)

	validNames := make(map[string]struct{}, len(newList))
	for _, u := range newList {
		validNames[u.name] = struct{}{}
	}
	var toClose []*activeSession
	s.mu.Lock()
	for id, sess := range s.sessions {
		if _, ok := validNames[sess.user]; !ok {
			toClose = append(toClose, sess)
			delete(s.sessions, id)
		}
	}
	s.mu.Unlock()
	for _, sess := range toClose {
		sess.close()
	}
	log.Printf("[server] reloaded users (%d active tokens, %d revoked sessions closed)", len(newList), len(toClose))
	return nil
}

// Run starts the HTTP/2 server and blocks until error.
func (s *Server) Run() error {
	mux := http.NewServeMux()
	mux.HandleFunc(proto.PathSession, s.handleSession)
	mux.HandleFunc(proto.PathHop, s.handleHop)
	mux.HandleFunc(proto.PathClose, s.handleClose)
	mux.HandleFunc(proto.PathStream, s.handleFallbackStream)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	})

	h2s := &http2.Server{
		MaxConcurrentStreams: 256,
		IdleTimeout:          5 * time.Minute,
	}

	if s.cfg.H2C {
		s.httpSrv = &http.Server{
			Addr:    s.cfg.Listen,
			Handler: h2c.NewHandler(mux, h2s),
		}
		log.Printf("[server] listening (h2c) on %s, UDP pool %s:%d-%d, kcp_wnd=%d", s.cfg.Listen, s.cfg.UDPBindIP, s.cfg.UDPPortMin, s.cfg.UDPPortMax, s.cfg.KCPWindow)
		return s.httpSrv.ListenAndServe()
	}

	s.httpSrv = &http.Server{
		Addr:    s.cfg.Listen,
		Handler: mux,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			NextProtos: []string{"h2", "http/1.1"},
		},
	}
	if err := http2.ConfigureServer(s.httpSrv, h2s); err != nil {
		return err
	}
	log.Printf("[server] listening (TLS 1.3 + h2) on %s, UDP pool %s:%d-%d, kcp_wnd=%d", s.cfg.Listen, s.cfg.UDPBindIP, s.cfg.UDPPortMin, s.cfg.UDPPortMax, s.cfg.KCPWindow)
	return s.httpSrv.ListenAndServeTLS(s.cfg.CertFile, s.cfg.KeyFile)
}

// Close shuts down the HTTP server and all active sessions.
func (s *Server) Close() error {
	s.mu.Lock()
	for id, sess := range s.sessions {
		sess.close()
		delete(s.sessions, id)
	}
	s.mu.Unlock()
	if s.httpSrv != nil {
		return s.httpSrv.Close()
	}
	return nil
}

func (s *Server) authenticate(r *http.Request) (authEntry, bool) {
	tok := r.Header.Get(proto.HeaderAuth)
	if len(tok) == 0 {
		return authEntry{}, false
	}
	s.authMu.RLock()
	users := s.users
	s.authMu.RUnlock()
	var matched authEntry
	ok := false
	for _, u := range users {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(u.token)) == 1 {
			matched = u
			ok = true
		}
	}
	return matched, ok
}

func (s *Server) checkAuth(r *http.Request) bool {
	_, ok := s.authenticate(r)
	return ok
}

func (s *Server) allocateUDP() (*net.UDPConn, int, error) {
	span := s.cfg.UDPPortMax - s.cfg.UDPPortMin + 1
	for i := 0; i < 64; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(span)))
		if err != nil {
			return nil, 0, err
		}
		port := s.cfg.UDPPortMin + int(n.Int64())
		addr, err := net.ResolveUDPAddr("udp", fmt.Sprintf("%s:%d", s.cfg.UDPBindIP, port))
		if err != nil {
			continue
		}
		conn, err := net.ListenUDP("udp", addr)
		if err != nil {
			continue
		}
		_ = conn.SetReadBuffer(8 * 1024 * 1024)
		_ = conn.SetWriteBuffer(8 * 1024 * 1024)
		return conn, port, nil
	}
	return nil, 0, fmt.Errorf("failed to allocate free UDP port in %d-%d", s.cfg.UDPPortMin, s.cfg.UDPPortMax)
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	user, ok := s.authenticate(r)
	if r.Method != http.MethodPost || !ok {
		http.NotFound(w, r)
		return
	}
	var req proto.SessionRequest
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)

	udpConn, udpPort, err := s.allocateUDP()
	if err != nil {
		http.Error(w, "udp alloc failed", http.StatusServiceUnavailable)
		return
	}

	var sid uint32
	s.mu.Lock()
	for {
		sid = binary.BigEndian.Uint32(randBytes(4))
		if sid != 0 {
			if _, exists := s.sessions[sid]; !exists {
				break
			}
		}
	}
	s.mu.Unlock()
	pt := uint8(0x60 + (randBytes(1)[0] & 0x1f))
	key := randBytes(32)
	epoch := uint32(1)

	codec, err := proto.NewCodec(sid, epoch, pt, key)
	if err != nil {
		_ = udpConn.Close()
		http.Error(w, "codec error", http.StatusInternalServerError)
		return
	}

	hopConn := proto.NewHopConn(sid, true, udpConn, codec, nil)
	kcpLn, err := kcp.ServeConn(nil, s.cfg.DataShards, s.cfg.ParityShards, hopConn)
	if err != nil {
		_ = hopConn.Close()
		http.Error(w, "kcp serve error", http.StatusInternalServerError)
		return
	}

	sess := &activeSession{
		id:          sid,
		user:        user.name,
		createdAt:   time.Now(),
		pt:          pt,
		epoch:       epoch,
		hopConn:     hopConn,
		kcpListener: kcpLn,
	}
	hopConn.SetUDPHandler(sess.handleUDPDatagram)
	hopConn.SetControlHandler(func(ft uint8, payload []byte) {
		s.handleInBandControl(sess, ft, payload)
	})

	var evicted *activeSession
	s.mu.Lock()
	if user.maxSessions > 0 {
		var count int
		var oldest *activeSession
		for _, existing := range s.sessions {
			if existing.user == user.name {
				count++
				if oldest == nil || existing.createdAt.Before(oldest.createdAt) {
					oldest = existing
				}
			}
		}
		if count >= user.maxSessions && oldest != nil {
			evicted = oldest
			delete(s.sessions, oldest.id)
		}
	}
	s.sessions[sid] = sess
	s.mu.Unlock()
	if evicted != nil {
		evicted.close()
		log.Printf("[server] session %08x [%s] evicted (max_sessions=%d)", evicted.id, user.name, user.maxSessions)
	}

	go s.serveKCPSession(sess)

	resp := proto.SessionResponse{
		SessionID:   sid,
		KeyB64:      base64.StdEncoding.EncodeToString(key),
		PayloadType: pt,
		UDPPort:     udpPort,
		Epoch:       epoch,
		HopMinSec:   s.cfg.HopMinSec,
		HopMaxSec:   s.cfg.HopMaxSec,
	}
	log.Printf("[server] session %08x [%s] created: udp=:%d pt=0x%02x", sid, user.name, udpPort, pt)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) performHop(sess *activeSession, clientEpoch uint32) (proto.HopResponse, error) {
	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		return proto.HopResponse{}, errors.New("session closed")
	}
	// Idempotent retry: if client retransmitted FrameHopReq for the same epoch, return the cached HopResponse.
	if clientEpoch > 0 && sess.lastHopReqEpoch == clientEpoch && sess.lastHopResp.UDPPort != 0 {
		resp := sess.lastHopResp
		sess.mu.Unlock()
		return resp, nil
	}
	sess.mu.Unlock()

	udpConn, udpPort, err := s.allocateUDP()
	if err != nil {
		return proto.HopResponse{}, err
	}

	newSSRC := binary.BigEndian.Uint32(randBytes(4))
	if newSSRC == 0 {
		newSSRC = 1
	}
	newPT := uint8(0x60 + (randBytes(1)[0] & 0x1f))
	newKey := randBytes(32)

	sess.mu.Lock()
	if sess.closed {
		sess.mu.Unlock()
		_ = udpConn.Close()
		return proto.HopResponse{}, errors.New("session closed")
	}
	if clientEpoch > 0 && sess.lastHopReqEpoch == clientEpoch && sess.lastHopResp.UDPPort != 0 {
		resp := sess.lastHopResp
		sess.mu.Unlock()
		_ = udpConn.Close()
		return resp, nil
	}
	sess.epoch++
	newEpoch := sess.epoch
	newCodec, err := proto.NewCodec(newSSRC, newEpoch, newPT, newKey)
	if err != nil {
		sess.mu.Unlock()
		_ = udpConn.Close()
		return proto.HopResponse{}, err
	}
	grace := proto.HopGracePeriod
	resp := proto.HopResponse{
		SessionID:   sess.id,
		WireSSRC:    newSSRC,
		PayloadType: newPT,
		KeyB64:      base64.StdEncoding.EncodeToString(newKey),
		UDPPort:     udpPort,
		Epoch:       newEpoch,
		GraceSec:    int(grace.Seconds()),
	}
	sess.lastHopReqEpoch = clientEpoch
	sess.lastHopResp = resp
	sess.mu.Unlock()

	sess.hopConn.PrepareHopServer(udpConn, newCodec, grace)
	log.Printf("[server] session %08x hop -> epoch=%d udp=:%d ssrc=%08x pt=0x%02x (grace=%s)", sess.id, newEpoch, udpPort, newSSRC, newPT, grace)
	return resp, nil
}

func (s *Server) handleInBandControl(sess *activeSession, frameType uint8, payload []byte) {
	switch frameType {
	case proto.FrameHopReq:
		var clientEpoch uint32
		if len(payload) >= 4 {
			clientEpoch = binary.BigEndian.Uint32(payload[:4])
		}
		resp, err := s.performHop(sess, clientEpoch)
		if err != nil {
			return
		}
		b, err := json.Marshal(resp)
		if err != nil {
			return
		}
		_ = sess.hopConn.SendFrame(proto.FrameHopResp, b)
	case proto.FrameClose:
		s.mu.Lock()
		delete(s.sessions, sess.id)
		s.mu.Unlock()
		sess.close()
		log.Printf("[server] session %08x closed in-band", sess.id)
	}
}

func (s *Server) handleHop(w http.ResponseWriter, r *http.Request) {
	user, ok := s.authenticate(r)
	if r.Method != http.MethodPost || !ok {
		http.NotFound(w, r)
		return
	}
	var req proto.HopRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		http.NotFound(w, r)
		return
	}

	s.mu.Lock()
	sess, exists := s.sessions[req.SessionID]
	s.mu.Unlock()
	if !exists {
		http.Error(w, "session not found", http.StatusGone)
		return
	}
	if sess.user != user.name {
		http.NotFound(w, r)
		return
	}

	resp, err := s.performHop(sess, req.Epoch)
	if err != nil {
		http.Error(w, err.Error(), http.StatusGone)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) handleClose(w http.ResponseWriter, r *http.Request) {
	user, ok := s.authenticate(r)
	if r.Method != http.MethodPost || !ok {
		http.NotFound(w, r)
		return
	}
	var req proto.CloseRequest
	_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)

	s.mu.Lock()
	sess, exists := s.sessions[req.SessionID]
	if exists && sess.user == user.name {
		delete(s.sessions, req.SessionID)
	} else {
		exists = false
	}
	s.mu.Unlock()

	if exists {
		sess.close()
		log.Printf("[server] session %08x [%s] closed by client", req.SessionID, user.name)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) serveKCPSession(sess *activeSession) {
	defer func() {
		s.mu.Lock()
		delete(s.sessions, sess.id)
		s.mu.Unlock()
		sess.close()
		log.Printf("[server] session %08x terminated", sess.id)
	}()

	// Bound initial KCP accept so abandoned /session calls never leak UDP sockets or goroutines.
	_ = sess.kcpListener.SetDeadline(time.Now().Add(15 * time.Second))
	kcpConn, err := sess.kcpListener.AcceptKCP()
	if err != nil {
		return
	}
	_ = sess.kcpListener.SetDeadline(time.Time{})
	proto.TuneKCP(kcpConn, s.cfg.KCPWindow)

	smuxSess, err := smux.Server(kcpConn, proto.SmuxConfig())
	if err != nil {
		_ = kcpConn.Close()
		return
	}
	sess.mu.Lock()
	sess.smuxSess = smuxSess
	sess.mu.Unlock()

	log.Printf("[server] session %08x KCP+smux established", sess.id)
	s.serveSmux(smuxSess, fmt.Sprintf("udp:%08x", sess.id))
}

func (s *Server) handleFallbackStream(w http.ResponseWriter, r *http.Request) {
	user, ok := s.authenticate(r)
	if r.Method != http.MethodPost || !ok {
		http.NotFound(w, r)
		return
	}
	if user.maxSessions > 0 {
		s.mu.Lock()
		active := s.h2Active[user.name]
		for _, sess := range s.sessions {
			if sess.user == user.name {
				active++
			}
		}
		if active >= user.maxSessions {
			s.mu.Unlock()
			http.Error(w, "too many sessions", http.StatusTooManyRequests)
			return
		}
		s.h2Active[user.name]++
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			s.h2Active[user.name]--
			if s.h2Active[user.name] <= 0 {
				delete(s.h2Active, user.name)
			}
			s.mu.Unlock()
		}()
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	// Required for HTTP/1.1 full-duplex streaming behind nginx (proxy_http_version 1.1):
	// prevents net/http from draining up to 256 KiB of request body before flushing 200 OK.
	_ = http.NewResponseController(w).EnableFullDuplex()

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	conn := proto.NewH2StreamConn(r.Body, w, flusher, nil)
	smuxSess, err := smux.Server(conn, proto.SmuxConfig())
	if err != nil {
		log.Printf("[server] h2 fallback smux error: %v", err)
		return
	}
	defer smuxSess.Close()

	log.Printf("[server] h2 fallback stream established from %s", r.RemoteAddr)
	s.serveSmux(smuxSess, "h2-fallback")
	log.Printf("[server] h2 fallback stream closed (%s)", r.RemoteAddr)
}

func (s *Server) serveSmux(sess *smux.Session, tag string) {
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		go s.handleProxyStream(stream, tag)
	}
}

func (s *Server) handleProxyStream(stream *smux.Stream, tag string) {
	defer stream.Close()

	var kind [1]byte
	if _, err := io.ReadFull(stream, kind[:]); err != nil {
		return
	}

	switch kind[0] {
	case proto.StreamKindTCP:
		host, port, err := proto.ReadAddr(stream)
		if err != nil {
			return
		}
		target := socks5.FormatHostPort(host, port)
		dst, err := net.DialTimeout("tcp", target, 6*time.Second)
		if err != nil {
			_, _ = stream.Write([]byte{0x01})
			return
		}
		defer dst.Close()

		if _, err := stream.Write([]byte{0x00}); err != nil {
			return
		}
		socks5.Relay(stream, dst)

	case proto.StreamKindUDP:
		// Length-prefixed UDP relay over HTTP/2 fallback stream: [uint16 len][ATYP+ADDR+PORT+data]
		s.handleStreamUDP(stream)
	}
}

func (s *Server) handleStreamUDP(stream *smux.Stream) {
	udpConn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return
	}
	defer udpConn.Close()

	var wmu sync.Mutex
	done := make(chan struct{})
	defer close(done)

	// Remote UDP -> smux stream
	go func() {
		buf := make([]byte, 2048)
		for {
			_ = udpConn.SetReadDeadline(time.Now().Add(60 * time.Second))
			n, src, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				_ = stream.Close()
				return
			}
			pkt, err := proto.EncodeAddr(make([]byte, 2, 64+n), src.IP.String(), uint16(src.Port))
			if err != nil {
				continue
			}
			pkt = append(pkt, buf[:n]...)
			binary.BigEndian.PutUint16(pkt[0:2], uint16(len(pkt)-2))
			wmu.Lock()
			_, werr := stream.Write(pkt)
			wmu.Unlock()
			if werr != nil {
				return
			}
		}
	}()

	// smux stream -> Remote UDP
	var lenBuf [2]byte
	for {
		if _, err := io.ReadFull(stream, lenBuf[:]); err != nil {
			return
		}
		l := int(binary.BigEndian.Uint16(lenBuf[:]))
		if l == 0 || l > 4096 {
			return
		}
		pkt := make([]byte, l)
		if _, err := io.ReadFull(stream, pkt); err != nil {
			return
		}
		host, port, n, err := proto.DecodeAddr(pkt)
		if err != nil {
			continue
		}
		dstAddr, err := net.ResolveUDPAddr("udp", socks5.FormatHostPort(host, port))
		if err != nil {
			continue
		}
		_, _ = udpConn.WriteToUDP(pkt[n:], dstAddr)
	}
}
