package proto

import (
	"crypto/rand"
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

func TestRTCPAndROCRollover(t *testing.T) {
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

	// Test RTCP RR/SR authentication + replay protection.
	rtcpPkt := tx.SealRTCP(nil, DirClientToServer, 1, []byte("hello-rtcp-12345"))
	if !IsRTCPPacket(rtcpPkt) {
		t.Fatal("expected IsRTCPPacket=true")
	}
	if len(rtcpPkt)%4 != 0 {
		t.Fatalf("RTCP packet not 32-bit aligned: len=%d", len(rtcpPkt))
	}
	cp := append([]byte(nil), rtcpPkt...)
	if err := rx.OpenRTCPInPlace(cp, DirClientToServer); err != nil {
		t.Fatalf("OpenRTCPInPlace failed: %v", err)
	}
	cp2 := append([]byte(nil), rtcpPkt...)
	if err := rx.OpenRTCPInPlace(cp2, DirClientToServer); err != ErrReplay {
		t.Fatalf("expected ErrReplay on duplicate RTCP, got %v", err)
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
