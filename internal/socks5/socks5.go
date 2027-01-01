package socks5

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"sync"

	"github.com/unisequence/h2u/internal/proto"
)

// DialFunc opens a tunnelled TCP stream to host:port.
type DialFunc func(host string, port uint16) (net.Conn, error)

// UDPSession represents a single SOCKS5 UDP ASSOCIATE flow tunnelled over H2U.
type UDPSession interface {
	Send(host string, port uint16, payload []byte) error
	Recv() (host string, port uint16, payload []byte, err error)
	Close() error
}

// OpenUDPFunc allocates a new H2U UDP relay session.
type OpenUDPFunc func() (UDPSession, error)

// Server is a local SOCKS5 proxy (TCP CONNECT + UDP ASSOCIATE, no-auth) meant to sit behind mihomo or curl.
type Server struct {
	Addr    string
	Dial    DialFunc
	OpenUDP OpenUDPFunc
	ln      net.Listener
}

// ListenAndServe starts accepting SOCKS5 connections on s.Addr.
func (s *Server) ListenAndServe() error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	s.ln = ln
	log.Printf("[socks5] listening on %s (TCP + UDP)", s.Addr)
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.handleConn(conn)
	}
}

// Close stops the listener.
func (s *Server) Close() error {
	if s.ln != nil {
		return s.ln.Close()
	}
	return nil
}

func (s *Server) handleConn(c net.Conn) {
	defer c.Close()

	// 1. Greeting: VER(1) NMETHODS(1) METHODS(N)
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	// 2. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	cmd, atyp := req[1], req[3]

	host, port, err := readSocksAddr(c, atyp)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	switch cmd {
	case 0x01: // CONNECT (TCP)
		s.handleTCPConnect(c, host, port)
	case 0x03: // UDP ASSOCIATE
		s.handleUDPAssociate(c)
	default:
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	}
}

func (s *Server) handleTCPConnect(c net.Conn, host string, port uint16) {
	remote, err := s.Dial(host, port)
	if err != nil {
		log.Printf("[socks5] dial %s:%d failed: %v", host, port, err)
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	Relay(c, remote)
}

func (s *Server) handleUDPAssociate(ctrl net.Conn) {
	if s.OpenUDP == nil {
		_, _ = ctrl.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	// Bind local UDP relay socket on the same IP as the SOCKS5 TCP listener.
	localIP := net.IPv4(127, 0, 0, 1)
	if ta, ok := ctrl.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil {
		if ip4 := ta.IP.To4(); ip4 != nil {
			localIP = ip4
		}
	}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: localIP, Port: 0})
	if err != nil {
		_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpConn.Close()

	udpSess, err := s.OpenUDP()
	if err != nil {
		_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer udpSess.Close()

	bindAddr := udpConn.LocalAddr().(*net.UDPAddr)
	reply := make([]byte, 10)
	reply[0] = 0x05
	reply[1] = 0x00
	reply[2] = 0x00
	reply[3] = 0x01
	copy(reply[4:8], bindAddr.IP.To4())
	binary.BigEndian.PutUint16(reply[8:10], uint16(bindAddr.Port))
	if _, err := ctrl.Write(reply); err != nil {
		return
	}

	var clientAddrMu sync.RWMutex
	var clientAddr *net.UDPAddr

	// Remote -> local client UDP
	go func() {
		for {
			host, port, payload, err := udpSess.Recv()
			if err != nil {
				return
			}
			clientAddrMu.RLock()
			dst := clientAddr
			clientAddrMu.RUnlock()
			if dst == nil {
				continue
			}
			pkt := make([]byte, 3, 3+64+len(payload))
			pkt[0], pkt[1], pkt[2] = 0, 0, 0 // RSV=0, FRAG=0
			pkt, err = proto.EncodeAddr(pkt, host, port)
			if err != nil {
				continue
			}
			pkt = append(pkt, payload...)
			_, _ = udpConn.WriteToUDP(pkt, dst)
		}
	}()

	// Local client UDP -> remote
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n < 10 || buf[2] != 0x00 { // ignore fragmented SOCKS5 UDP
				continue
			}
			clientAddrMu.Lock()
			clientAddr = from
			clientAddrMu.Unlock()

			host, port, consumed, err := proto.DecodeAddr(buf[3:n])
			if err != nil {
				continue
			}
			data := buf[3+consumed : n]
			_ = udpSess.Send(host, port, data)
		}
	}()

	// Per RFC 1928, UDP association lives until the TCP control connection closes.
	_, _ = io.Copy(io.Discard, ctrl)
}

func readSocksAddr(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", 0, fmt.Errorf("unsupported atyp %d", atyp)
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(p[:]), nil
}

// Relay copies data bidirectionally between a and b until both directions finish or error.
func Relay(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(b, a)
		if cw, ok := b.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(a, b)
		if cw, ok := a.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}

// FormatHostPort joins host and uint16 port safely for IPv4/IPv6/domain.
func FormatHostPort(host string, port uint16) string {
	return net.JoinHostPort(host, fmt.Sprintf("%d", port))
}
