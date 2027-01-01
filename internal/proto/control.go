package proto

import "time"

const (
	PathSession = "/h2u/v1/session"
	PathHop     = "/h2u/v1/hop"
	PathClose   = "/h2u/v1/close"
	PathStream  = "/h2u/v1/stream"

	HeaderAuth = "X-H2U-Token"

	DefaultMTU = 1350
)

// SessionRequest is sent by the client over HTTP/2 TLS to open a zero-handshake UDP session.
type SessionRequest struct {
	ClientNonce string `json:"client_nonce"`
}

// SessionResponse returns the ephemeral session key, SSRC (session_id), RTP payload type, and server UDP port.
type SessionResponse struct {
	SessionID   uint32 `json:"session_id"`
	KeyB64      string `json:"key"`
	PayloadType uint8  `json:"pt"`
	UDPPort     int    `json:"udp_port"`
	Epoch       uint32 `json:"epoch"`
	HopMinSec   int    `json:"hop_min_sec"`
	HopMaxSec   int    `json:"hop_max_sec"`
}

// HopRequest requests a make-before-break UDP port and key rotation for an existing session.
type HopRequest struct {
	SessionID uint32 `json:"session_id"`
	Epoch     uint32 `json:"epoch"`
}

// HopResponse returns the new UDP port, key, wire SSRC and RTP payload type; the old slot stays alive during GraceSec.
type HopResponse struct {
	SessionID   uint32 `json:"session_id"`
	WireSSRC    uint32 `json:"wire_ssrc"`
	PayloadType uint8  `json:"pt"`
	KeyB64      string `json:"key"`
	UDPPort     int    `json:"udp_port"`
	Epoch       uint32 `json:"epoch"`
	GraceSec    int    `json:"grace_sec"`
}

// CloseRequest tears down an active session immediately.
type CloseRequest struct {
	SessionID uint32 `json:"session_id"`
}

// StreamTarget is the first message written inside a smux stream (both UDP-KCP and HTTP/2 fallback)
// to tell the server which destination TCP address to dial.
type StreamTarget struct {
	Host string
	Port uint16
}

// Timing defaults.
const (
	KeepaliveMin      = 20 * time.Second
	KeepaliveMax      = 25 * time.Second
	UDPProbeTimeout   = 2500 * time.Millisecond
	UDPDeadTimeout    = 4 * time.Second
	HopGracePeriod    = 6 * time.Second
	FallbackRetryInit = 30 * time.Second
	FallbackRetryMax  = 5 * time.Minute
)
