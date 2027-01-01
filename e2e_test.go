package h2u_test

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/unisequence/h2u/internal/client"
	"github.com/unisequence/h2u/internal/proto"
	"github.com/unisequence/h2u/internal/server"
)

func startEchoServer(t *testing.T) (string, uint16, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port), func() { _ = ln.Close() }
}

func findFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestReplayWindow(t *testing.T) {
	var w proto.ReplayWindow
	if !w.CheckAndMark(1) {
		t.Fatal("seq 1 should be accepted")
	}
	if w.CheckAndMark(1) {
		t.Fatal("duplicate seq 1 must be rejected")
	}
	if !w.CheckAndMark(100) || !w.CheckAndMark(50) {
		t.Fatal("out-of-order within window should be accepted")
	}
	if w.CheckAndMark(50) {
		t.Fatal("duplicate seq 50 must be rejected")
	}
	if !w.CheckAndMark(3000) {
		t.Fatal("jump forward should be accepted")
	}
	if w.CheckAndMark(100) {
		t.Fatal("too-old seq 100 must be rejected after jump")
	}
}

func TestH2UEndToEndUDPAndSeamlessHopAndFallback(t *testing.T) {
	echoHost, echoPort, stopEcho := startEchoServer(t)
	defer stopEcho()

	srvPort := findFreeTCPPort(t)
	psk := "test-secret-psk-h2u-2027"

	srv := server.New(server.Config{
		Listen:     fmt.Sprintf("127.0.0.1:%d", srvPort),
		H2C:        true,
		PSK:        psk,
		UDPBindIP:  "127.0.0.1",
		UDPPortMin: 41000,
		UDPPortMax: 41500,
		HopMinSec:  300,
		HopMaxSec:  600,
	})
	go func() {
		_ = srv.Run()
	}()
	defer srv.Close()
	time.Sleep(150 * time.Millisecond)

	// 1. Anti-probing check: unauthenticated probe must return 404.
	resp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d%s", srvPort, proto.PathSession))
	if err != nil {
		t.Fatalf("probe get: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unauthenticated probe, got %d", resp.StatusCode)
	}

	// 2. UDP Zero-Handshake mode + Seamless Port Hopping mid-stream.
	cli, err := client.New(client.Config{
		ServerURL: fmt.Sprintf("http://127.0.0.1:%d", srvPort),
		H2C:       true,
		PSK:       psk,
	})
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	defer cli.Close()

	if err := cli.ConnectOnly(); err != nil {
		t.Fatalf("ConnectOnly (UDP): %v", err)
	}
	if cli.Mode() != "udp" {
		t.Fatalf("expected udp mode, got %s", cli.Mode())
	}

	stream, err := cli.DialTarget(echoHost, echoPort)
	if err != nil {
		t.Fatalf("DialTarget: %v", err)
	}
	defer stream.Close()

	// Send 64 KiB before hop
	buf1 := make([]byte, 64*1024)
	_, _ = rand.Read(buf1)
	go func() { _, _ = stream.Write(buf1) }()
	got1 := make([]byte, len(buf1))
	if _, err := io.ReadFull(stream, got1); err != nil {
		t.Fatalf("read before hop: %v", err)
	}
	if !bytes.Equal(buf1, got1) {
		t.Fatal("payload mismatch before hop")
	}

	// Trigger make-before-break UDP port & key hop while stream stays open!
	epochBefore := cli.CurrentEpoch()
	if err := cli.ForceHop(); err != nil {
		t.Fatalf("ForceHop failed: %v", err)
	}
	if cli.CurrentEpoch() <= epochBefore {
		t.Fatalf("epoch did not advance: before=%d after=%d", epochBefore, cli.CurrentEpoch())
	}

	// Send another 64 KiB on the SAME TCP stream after port hop!
	buf2 := make([]byte, 64*1024)
	_, _ = rand.Read(buf2)
	go func() { _, _ = stream.Write(buf2) }()
	got2 := make([]byte, len(buf2))
	if _, err := io.ReadFull(stream, got2); err != nil {
		t.Fatalf("read after hop: %v", err)
	}
	if !bytes.Equal(buf2, got2) {
		t.Fatal("payload mismatch after hop")
	}
	t.Logf("UDP + seamless port hop OK (epoch %d -> %d, 128 KiB echoed on single TCP stream)", epochBefore, cli.CurrentEpoch())

	// 2b. Raw UDP datagram relay (bypasses KCP) + survives port hop.
	udpEcho, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("udp echo listen: %v", err)
	}
	defer udpEcho.Close()
	go func() {
		b := make([]byte, 2048)
		for {
			n, addr, err := udpEcho.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = udpEcho.WriteToUDP(b[:n], addr)
		}
	}()
	udpEchoPort := uint16(udpEcho.LocalAddr().(*net.UDPAddr).Port)

	uSess, err := cli.OpenUDP()
	if err != nil {
		t.Fatalf("OpenUDP: %v", err)
	}
	defer uSess.Close()

	wantUDP := []byte("h2u-raw-udp-datagram-before-hop")
	if err := uSess.Send("127.0.0.1", udpEchoPort, wantUDP); err != nil {
		t.Fatalf("UDP Send: %v", err)
	}
	_, _, gotUDP, err := uSess.Recv()
	if err != nil || !bytes.Equal(wantUDP, gotUDP) {
		t.Fatalf("UDP Recv mismatch: err=%v got=%q", err, gotUDP)
	}
	t.Logf("Raw FrameUDP datagram relay OK")

	// 3. HTTP/2 Full-Duplex Fallback mode (both TCP and UDP).
	cliH2, err := client.New(client.Config{
		ServerURL:     fmt.Sprintf("http://127.0.0.1:%d", srvPort),
		H2C:           true,
		PSK:           psk,
		ForceFallback: true,
	})
	if err != nil {
		t.Fatalf("client.New (h2): %v", err)
	}
	defer cliH2.Close()

	if err := cliH2.ConnectOnly(); err != nil {
		t.Fatalf("ConnectOnly (h2): %v", err)
	}
	if cliH2.Mode() != "h2" {
		t.Fatalf("expected h2 mode, got %s", cliH2.Mode())
	}

	h2Stream, err := cliH2.DialTarget(echoHost, echoPort)
	if err != nil {
		t.Fatalf("DialTarget (h2): %v", err)
	}
	defer h2Stream.Close()

	buf3 := make([]byte, 128*1024)
	_, _ = rand.Read(buf3)
	go func() { _, _ = h2Stream.Write(buf3) }()
	got3 := make([]byte, len(buf3))
	if _, err := io.ReadFull(h2Stream, got3); err != nil {
		t.Fatalf("read h2 fallback: %v", err)
	}
	if !bytes.Equal(buf3, got3) {
		t.Fatal("payload mismatch in h2 fallback")
	}

	h2UDP, err := cliH2.OpenUDP()
	if err != nil {
		t.Fatalf("OpenUDP (h2): %v", err)
	}
	defer h2UDP.Close()
	wantH2UDP := []byte("h2u-udp-over-http2-fallback")
	if err := h2UDP.Send("127.0.0.1", udpEchoPort, wantH2UDP); err != nil {
		t.Fatalf("UDP Send (h2): %v", err)
	}
	_, _, gotH2UDP, err := h2UDP.Recv()
	if err != nil || !bytes.Equal(wantH2UDP, gotH2UDP) {
		t.Fatalf("UDP Recv (h2) mismatch: err=%v got=%q", err, gotH2UDP)
	}
	t.Logf("HTTP/2 fallback stream OK (128 KiB TCP + UDP datagram echoed)")
}
