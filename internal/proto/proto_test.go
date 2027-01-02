package proto

import (
	"crypto/rand"
	"encoding/binary"
	"net"
	"testing"
)

func TestSTUNBindingRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	var txID [12]byte
	_, _ = rand.Read(txID[:])

	req := BuildSTUNBindingRequest(key, txID)
	if !IsSTUNPacket(req) {
		t.Fatal("expected IsSTUNPacket=true")
	}
	gotTx, ok := VerifySTUNBindingRequest(req, key)
	if !ok || gotTx != txID {
		t.Fatalf("VerifySTUNBindingRequest failed: ok=%v", ok)
	}
	// Wrong key must be rejected silently.
	badKey := make([]byte, 32)
	if _, ok := VerifySTUNBindingRequest(req, badKey); ok {
		t.Fatal("expected wrong key STUN request to fail")
	}

	peer := &net.UDPAddr{IP: net.ParseIP("203.0.113.42"), Port: 54321}
	resp := BuildSTUNBindingResponse(key, txID, peer)
	if !VerifySTUNBindingResponse(resp, key, txID) {
		t.Fatal("VerifySTUNBindingResponse failed")
	}
	var wrongTx [12]byte
	if VerifySTUNBindingResponse(resp, key, wrongTx) {
		t.Fatal("expected wrong txID STUN response to fail")
	}
}

func TestSTUNReplayCannotHijackPeer(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	codec, err := NewCodec(0x11223344, 1, 0x6a, key)
	if err != nil {
		t.Fatal(err)
	}
	srvConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	hc := NewHopConn(0x11223344, true, srvConn, codec, nil)
	defer hc.Close()

	var txID [12]byte
	_, _ = rand.Read(txID[:])
	legit := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40001}
	attacker := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40002}

	if !hc.bindSTUNServerSlot(hc.active, txID, legit) {
		t.Fatal("expected initial STUN bind from legit peer to succeed")
	}
	if hc.bindSTUNServerSlot(hc.active, txID, attacker) {
		t.Fatal("replayed STUN from attacker must be rejected")
	}
	var txID2 [12]byte
	_, _ = rand.Read(txID2[:])
	if hc.bindSTUNServerSlot(hc.active, txID2, attacker) {
		t.Fatal("STUN with new txID from attacker on already-bound slot must be rejected")
	}
	if !udpAddrEqual(hc.active.peer, legit) {
		t.Fatalf("peer was hijacked: got %v want %v", hc.active.peer, legit)
	}
}

func TestRTCPAndDistinctSSRCAndROCRollover(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	tx, err := NewCodec(0x11223344, 1, 0x6a, key)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewCodec(0x11223344, 1, 0x6a, key)
	if err != nil {
		t.Fatal(err)
	}

	// Distinct SSRCs for C2S vs S2C.
	c2sPkt := tx.Seal(nil, DirClientToServer, 1, FrameKCP, []byte("a"))
	s2cPkt := tx.Seal(nil, DirServerToClient, 1, FrameKCP, []byte("b"))
	if binary.BigEndian.Uint32(c2sPkt[8:12]) == binary.BigEndian.Uint32(s2cPkt[8:12]) {
		t.Fatal("expected distinct SSRC for C2S and S2C")
	}

	// RFC 3550/3711 RTCP RR (52B, length=7) and SR (72B, length=12).
	rr := tx.SealRTCP(nil, DirClientToServer, 1, []byte("hello-rtcp-12345"))
	if !IsRTCPPacket(rr) || len(rr) != 52 || binary.BigEndian.Uint16(rr[2:4]) != 7 {
		t.Fatalf("bad RR: len=%d rtcpLen=%d", len(rr), binary.BigEndian.Uint16(rr[2:4]))
	}
	sr := tx.SealRTCP(nil, DirServerToClient, 1, []byte("hello-rtcp-12345"))
	if !IsRTCPPacket(sr) || len(sr) != 72 || binary.BigEndian.Uint16(sr[2:4]) != 12 {
		t.Fatalf("bad SR: len=%d rtcpLen=%d", len(sr), binary.BigEndian.Uint16(sr[2:4]))
	}
	if err := rx.OpenRTCPInPlace(append([]byte(nil), rr...), DirClientToServer); err != nil {
		t.Fatalf("OpenRTCPInPlace RR failed: %v", err)
	}
	if err := rx.OpenRTCPInPlace(append([]byte(nil), rr...), DirClientToServer); err != ErrReplay {
		t.Fatalf("expected ErrReplay on duplicate RR, got %v", err)
	}
	if err := tx.OpenRTCPInPlace(append([]byte(nil), sr...), DirServerToClient); err != nil {
		t.Fatalf("OpenRTCPInPlace SR failed: %v", err)
	}

	// Test RFC 3711 ROC rollover across 65535 -> 65536 -> 131072 including out-of-order packets.
	for _, seq := range []uint64{1, 30000, 60000, 65534, 65535, 65536, 65537, 65533, 65538, 95000, 120000, 131071, 131072, 131070} {
		pkt := tx.Seal(nil, DirClientToServer, seq, FrameKCP, []byte("payload"))
		ft, pl, gotSeq, err := rx.OpenInPlace(pkt, DirClientToServer)
		if err != nil {
			t.Fatalf("seq %d failed: %v", seq, err)
		}
		if ft != FrameKCP || string(pl) != "payload" || gotSeq != seq {
			t.Fatalf("seq %d mismatch: ft=%d pl=%q gotSeq=%d", seq, ft, pl, gotSeq)
		}
	}
}
