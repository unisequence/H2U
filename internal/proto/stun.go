package proto

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"hash/crc32"
	"net"
)

const (
	stunHeaderLen    = 20
	stunMagicCookie  = uint32(0x2112A442)
	stunTypeBindReq  = uint16(0x0001)
	stunTypeBindResp = uint16(0x0101)

	stunAttrUsername        = uint16(0x0006)
	stunAttrMessageInteg    = uint16(0x0008)
	stunAttrXorMappedAddr   = uint16(0x0020)
	stunAttrPriority        = uint16(0x0024)
	stunAttrIceControlling  = uint16(0x802A)
	stunAttrFingerprint     = uint16(0x8028)
	stunMessageIntegrityLen = 20
	stunFingerprintXOR      = uint32(0x5354554E)
)

// IsSTUNPacket checks RFC 5764 / RFC 7983 demux rules (first 2 bits == 00) and RFC 5389 magic cookie.
func IsSTUNPacket(pkt []byte) bool {
	if len(pkt) < stunHeaderLen {
		return false
	}
	if (pkt[0] & 0xC0) != 0 {
		return false
	}
	return binary.BigEndian.Uint32(pkt[4:8]) == stunMagicCookie
}

func stunHMAC(key, msg []byte) [20]byte {
	mac := hmac.New(sha1.New, key)
	mac.Write(msg)
	var out [20]byte
	mac.Sum(out[:0])
	return out
}

func deriveICEUsername(key []byte) string {
	h := sha256.New()
	h.Write([]byte("h2u-ice-ufrag-v1"))
	h.Write(key)
	var sum [32]byte
	h.Sum(sum[:0])
	// Standard WebRTC ICE username format: "<4-char-remote>:<4-char-local>" (9 bytes, padded to 12).
	return hex.EncodeToString(sum[0:2]) + ":" + hex.EncodeToString(sum[2:4])
}

func appendSTUNAttr(buf []byte, attrType uint16, val []byte) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], attrType)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(val)))
	buf = append(buf, hdr[:]...)
	buf = append(buf, val...)
	if rem := len(val) % 4; rem != 0 {
		for i := 0; i < 4-rem; i++ {
			buf = append(buf, 0)
		}
	}
	return buf
}

func appendSTUNIntegrityAndFingerprint(pkt, key []byte) []byte {
	// RFC 5389 §15.4: length field during HMAC calculation includes MESSAGE-INTEGRITY (24B)
	// and excludes any trailing attributes (such as FINGERPRINT).
	miTotalLen := len(pkt) - stunHeaderLen + 4 + stunMessageIntegrityLen
	binary.BigEndian.PutUint16(pkt[2:4], uint16(miTotalLen))
	sum := stunHMAC(key, pkt)
	pkt = appendSTUNAttr(pkt, stunAttrMessageInteg, sum[:])

	// RFC 5389 §15.5: length field during FINGERPRINT CRC-32 includes FINGERPRINT (8B).
	fpTotalLen := len(pkt) - stunHeaderLen + 8
	binary.BigEndian.PutUint16(pkt[2:4], uint16(fpTotalLen))
	fp := crc32.ChecksumIEEE(pkt) ^ stunFingerprintXOR
	var fpVal [4]byte
	binary.BigEndian.PutUint32(fpVal[:], fp)
	pkt = appendSTUNAttr(pkt, stunAttrFingerprint, fpVal[:])
	return pkt
}

// BuildSTUNBindingRequest constructs an RFC 5389 / RFC 5245 WebRTC ICE Binding Request
// with USERNAME, PRIORITY, ICE-CONTROLLING, MESSAGE-INTEGRITY (HMAC-SHA1), and FINGERPRINT (CRC-32).
func BuildSTUNBindingRequest(key []byte, txID [12]byte) []byte {
	pkt := make([]byte, stunHeaderLen, 96)
	binary.BigEndian.PutUint16(pkt[0:2], stunTypeBindReq)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])

	pkt = appendSTUNAttr(pkt, stunAttrUsername, []byte(deriveICEUsername(key)))

	// Standard WebRTC host/srflx ICE priority (0x6e001eff).
	var prio [4]byte
	binary.BigEndian.PutUint32(prio[:], 0x6e001eff)
	pkt = appendSTUNAttr(pkt, stunAttrPriority, prio[:])

	// 8-byte ICE-CONTROLLING tie-breaker derived from txID.
	pkt = appendSTUNAttr(pkt, stunAttrIceControlling, txID[:8])

	return appendSTUNIntegrityAndFingerprint(pkt, key)
}

// VerifySTUNBindingRequest validates an incoming RFC 5389 STUN Binding Request
// and verifies its FINGERPRINT and MESSAGE-INTEGRITY attributes in constant time.
func VerifySTUNBindingRequest(pkt, key []byte) (txID [12]byte, ok bool) {
	if !IsSTUNPacket(pkt) || len(pkt) < stunHeaderLen+4+stunMessageIntegrityLen {
		return txID, false
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != stunTypeBindReq {
		return txID, false
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if stunHeaderLen+msgLen != len(pkt) {
		return txID, false
	}
	if !verifySTUNIntegrity(pkt, key) {
		return txID, false
	}
	copy(txID[:], pkt[8:20])
	return txID, true
}

// BuildSTUNBindingResponse constructs a valid RFC 5389 STUN Binding Success Response
// containing XOR-MAPPED-ADDRESS, MESSAGE-INTEGRITY, and FINGERPRINT.
func BuildSTUNBindingResponse(key []byte, txID [12]byte, peer *net.UDPAddr) []byte {
	pkt := make([]byte, stunHeaderLen, 96)
	binary.BigEndian.PutUint16(pkt[0:2], stunTypeBindResp)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])

	if peer != nil {
		if ip4 := peer.IP.To4(); ip4 != nil {
			var v [8]byte
			v[0] = 0x00
			v[1] = 0x01 // IPv4
			binary.BigEndian.PutUint16(v[2:4], uint16(peer.Port)^uint16(stunMagicCookie>>16))
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
			for i := 0; i < 4; i++ {
				v[4+i] = ip4[i] ^ cookie[i]
			}
			pkt = appendSTUNAttr(pkt, stunAttrXorMappedAddr, v[:])
		} else if ip16 := peer.IP.To16(); ip16 != nil {
			var v [20]byte
			v[0] = 0x00
			v[1] = 0x02 // IPv6
			binary.BigEndian.PutUint16(v[2:4], uint16(peer.Port)^uint16(stunMagicCookie>>16))
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
			copy(mask[4:16], txID[:])
			for i := 0; i < 16; i++ {
				v[4+i] = ip16[i] ^ mask[i]
			}
			pkt = appendSTUNAttr(pkt, stunAttrXorMappedAddr, v[:])
		}
	}

	return appendSTUNIntegrityAndFingerprint(pkt, key)
}

// VerifySTUNBindingResponse validates an incoming STUN Binding Success Response,
// checks txID match, and verifies FINGERPRINT and MESSAGE-INTEGRITY in constant time.
func VerifySTUNBindingResponse(pkt, key []byte, expectedTxID [12]byte) bool {
	if !IsSTUNPacket(pkt) || len(pkt) < stunHeaderLen+4+stunMessageIntegrityLen {
		return false
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != stunTypeBindResp {
		return false
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if stunHeaderLen+msgLen != len(pkt) {
		return false
	}
	var gotTx [12]byte
	copy(gotTx[:], pkt[8:20])
	if gotTx != expectedTxID {
		return false
	}
	return verifySTUNIntegrity(pkt, key)
}

func verifySTUNIntegrity(pkt, key []byte) bool {
	miOff := -1
	off := stunHeaderLen
	for off+4 <= len(pkt) {
		attrType := binary.BigEndian.Uint16(pkt[off : off+2])
		attrLen := int(binary.BigEndian.Uint16(pkt[off+2 : off+4]))
		padded := (attrLen + 3) &^ 3
		if off+4+padded > len(pkt) {
			return false
		}
		if attrType == stunAttrMessageInteg {
			if attrLen != stunMessageIntegrityLen {
				return false
			}
			miOff = off
		} else if attrType == stunAttrFingerprint {
			if attrLen != 4 {
				return false
			}
			gotFP := binary.BigEndian.Uint32(pkt[off+4 : off+8])
			wantFP := crc32.ChecksumIEEE(pkt[:off]) ^ stunFingerprintXOR
			if gotFP != wantFP {
				return false
			}
		}
		off += 4 + padded
	}
	if miOff < 0 {
		return false
	}
	// RFC 5389 §15.4: compute HMAC with STUN length adjusted to end of MESSAGE-INTEGRITY.
	tmp := make([]byte, miOff)
	copy(tmp, pkt[:miOff])
	miLenField := uint16(miOff - stunHeaderLen + 4 + stunMessageIntegrityLen)
	binary.BigEndian.PutUint16(tmp[2:4], miLenField)
	expected := stunHMAC(key, tmp)
	return hmac.Equal(expected[:], pkt[miOff+4:miOff+4+stunMessageIntegrityLen])
}
