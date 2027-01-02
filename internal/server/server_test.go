package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/unisequence/h2u/internal/proto"
)

// Regression test: HTTP/1.1 chunked POST to /h2u/v1/stream (as proxied by nginx proxy_http_version 1.1)
// must immediately flush "200 OK" response headers while the request body remains open (EnableFullDuplex).
func TestFallbackStreamHTTP11FullDuplex(t *testing.T) {
	srv := New(Config{
		PSK:        "test-token",
		UDPBindIP:  "127.0.0.1",
		UDPPortMin: 43000,
		UDPPortMax: 43100,
	})
	defer srv.Close()

	mux := http.NewServeMux()
	mux.HandleFunc(proto.PathStream, srv.handleFallbackStream)
	ts := httptest.NewServer(mux)
	defer ts.Close()

	addr := strings.TrimPrefix(ts.URL, "http://")
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial httptest: %v", err)
	}
	defer conn.Close()

	req := fmt.Sprintf("POST %s HTTP/1.1\r\nHost: %s\r\n%s: test-token\r\nTransfer-Encoding: chunked\r\n\r\n",
		proto.PathStream, addr, proto.HeaderAuth)
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write request: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("expected immediate HTTP/1.1 200 OK with open request body (EnableFullDuplex), got err: %v", err)
	}
	if !strings.Contains(statusLine, "200 OK") {
		t.Fatalf("unexpected status line: %q", statusLine)
	}
}

// Regression test: in multi-user mode, user B must not be able to hop or close user A's session.
func TestSessionOwnershipEnforcement(t *testing.T) {
	srv := New(Config{
		Users: map[string]UserConfig{
			"alice": {Token: "tok-alice"},
			"bob":   {Token: "tok-bob"},
		},
		UDPBindIP:  "127.0.0.1",
		UDPPortMin: 43100,
		UDPPortMax: 43200,
	})
	defer srv.Close()

	// Alice creates a session.
	req := httptest.NewRequest(http.MethodPost, proto.PathSession, bytes.NewReader([]byte(`{}`)))
	req.Header.Set(proto.HeaderAuth, "tok-alice")
	rec := httptest.NewRecorder()
	srv.handleSession(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("alice /session: got %d", rec.Code)
	}
	var sr proto.SessionResponse
	if err := json.NewDecoder(rec.Body).Decode(&sr); err != nil {
		t.Fatalf("decode SessionResponse: %v", err)
	}

	// Bob tries to /hop Alice's session -> must get 404.
	hopBody, _ := json.Marshal(proto.HopRequest{SessionID: sr.SessionID, Epoch: 1})
	hopReq := httptest.NewRequest(http.MethodPost, proto.PathHop, bytes.NewReader(hopBody))
	hopReq.Header.Set(proto.HeaderAuth, "tok-bob")
	hopRec := httptest.NewRecorder()
	srv.handleHop(hopRec, hopReq)
	if hopRec.Code != http.StatusNotFound {
		t.Fatalf("bob /hop alice's session: got %d want 404", hopRec.Code)
	}

	// Bob tries to /close Alice's session -> session must remain alive.
	closeBody, _ := json.Marshal(proto.CloseRequest{SessionID: sr.SessionID})
	closeReq := httptest.NewRequest(http.MethodPost, proto.PathClose, bytes.NewReader(closeBody))
	closeReq.Header.Set(proto.HeaderAuth, "tok-bob")
	closeRec := httptest.NewRecorder()
	srv.handleClose(closeRec, closeReq)

	srv.mu.Lock()
	_, stillAlive := srv.sessions[sr.SessionID]
	srv.mu.Unlock()
	if !stillAlive {
		t.Fatal("bob was able to close alice's session")
	}

	// Alice closes her own session -> session must be removed.
	aliceClose := httptest.NewRequest(http.MethodPost, proto.PathClose, bytes.NewReader(closeBody))
	aliceClose.Header.Set(proto.HeaderAuth, "tok-alice")
	srv.handleClose(httptest.NewRecorder(), aliceClose)

	srv.mu.Lock()
	_, afterAliceClose := srv.sessions[sr.SessionID]
	srv.mu.Unlock()
	if afterAliceClose {
		t.Fatal("alice's session was not closed by alice")
	}
}
