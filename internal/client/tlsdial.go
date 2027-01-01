package client

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

type tcpDialError struct{ err error }

func (e tcpDialError) Error() string { return e.err.Error() }
func (e tcpDialError) Unwrap() error { return e.err }

// Default non-Chrome TLS fingerprint fallback order (avoids over-saturated Chrome uTLS).
var autoProfiles = []string{"firefox", "safari", "ios", "native"}

type tlsDialer struct {
	sni      string
	insecure bool
	profiles []string

	mu        sync.Mutex
	activeIdx int
}

func newTLSDialer(sni string, insecure bool, fp string) *tlsDialer {
	fp = strings.ToLower(strings.TrimSpace(fp))
	var profiles []string
	switch fp {
	case "", "auto":
		profiles = autoProfiles
	case "firefox", "safari", "ios", "native":
		profiles = []string{fp}
	default:
		log.Printf("[tls] unknown fingerprint %q, using auto (firefox/safari/ios/native)", fp)
		profiles = autoProfiles
	}
	return &tlsDialer{
		sni:      sni,
		insecure: insecure,
		profiles: profiles,
	}
}

func (d *tlsDialer) DialTLSContext(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
	host := d.sni
	if host == "" {
		h, _, err := net.SplitHostPort(addr)
		if err == nil {
			host = h
		} else {
			host = addr
		}
	}

	d.mu.Lock()
	startIdx := d.activeIdx
	d.mu.Unlock()

	var lastErr error
	for attempt := 0; attempt < len(d.profiles); attempt++ {
		idx := (startIdx + attempt) % len(d.profiles)
		prof := d.profiles[idx]

		conn, err := d.dialWithProfile(ctx, network, addr, host, prof)
		if err == nil {
			d.mu.Lock()
			if d.activeIdx != idx {
				log.Printf("[tls] switched fingerprint profile -> %s", prof)
				d.activeIdx = idx
			}
			d.mu.Unlock()
			return conn, nil
		}
		lastErr = err
		// Do not rotate TLS fingerprint on raw TCP/DNS network outages (WAN flap, DNS timeout).
		var te tcpDialError
		if errors.As(err, &te) {
			return nil, fmt.Errorf("h2u tcp dial failed: %w", err)
		}
		if len(d.profiles) > 1 {
			log.Printf("[tls] profile %s handshake failed (%v), trying next profile", prof, err)
		}
	}
	return nil, fmt.Errorf("h2u tls dial failed: %w", lastErr)
}

func (d *tlsDialer) dialWithProfile(ctx context.Context, network, addr, sni, prof string) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: 8 * time.Second}
	rawConn, err := dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, tcpDialError{err: err}
	}

	if prof == "native" {
		// Compact classical X25519 ClientHello (~300B, single TCP segment, no PQ fragmentation).
		cfg := &tls.Config{
			ServerName:         sni,
			InsecureSkipVerify: d.insecure,
			MinVersion:         tls.VersionTLS13,
			CurvePreferences:   []tls.CurveID{tls.X25519},
			NextProtos:         []string{"h2"},
		}
		tconn := tls.Client(rawConn, cfg)
		if err := tconn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return tconn, nil
	}

	var helloID utls.ClientHelloID
	switch prof {
	case "firefox":
		helloID = utls.HelloFirefox_Auto
	case "safari":
		helloID = utls.HelloSafari_Auto
	case "ios":
		helloID = utls.HelloIOS_Auto
	default:
		helloID = utls.HelloFirefox_Auto
	}

	ucfg := &utls.Config{
		ServerName:         sni,
		InsecureSkipVerify: d.insecure,
		NextProtos:         []string{"h2"},
	}
	uconn := utls.UClient(rawConn, ucfg, helloID)
	if err := uconn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	return uconn, nil
}
