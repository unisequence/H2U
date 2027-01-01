package proto

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"net"
)

const (
	stunHeaderLen    = 20
	stunMagicCookie  = uint32(0x2112A442)
	stunTypeBindReq  = uint16(0x0001)
	stunTypeBindResp = uint16(0x0101)

	stunAttrXorMappedAddr   = uint16(0x0020)
	stunAttrMessageInteg    = uint16(0x0008)
	stunMessageIntegrityLen = 20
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

// BuildSTUNBindingRequest constructs a valid RFC 5389 STUN Binding Request
// authenticated with a MESSAGE-INTEGRITY HMAC-SHA1 attribute keyed by the session key.
func BuildSTUNBindingRequest(key []byte, txID [12]byte) []byte {
	// 20-byte header + 4-byte attr header + 20-byte HMAC-SHA1 = 44 bytes.
	const attrLen = 4 + stunMessageIntegrityLen
	pkt := make([]byte, stunHeaderLen+attrLen)
	binary.BigEndian.PutUint16(pkt[0:2], stunTypeBindReq)
	binary.BigEndian.PutUint16(pkt[2:4], attrLen)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])

	// RFC 5389 §15.4: HMAC covers the message up to (not including) MESSAGE-INTEGRITY,
	// with header length including MESSAGE-INTEGRITY.
	sum := stunHMAC(key, pkt[:stunHeaderLen])
	binary.BigEndian.PutUint16(pkt[20:22], stunAttrMessageInteg)
	binary.BigEndian.PutUint16(pkt[22:24], stunMessageIntegrityLen)
	copy(pkt[24:44], sum[:])
	return pkt
}

// VerifySTUNBindingRequest validates an incoming RFC 5389 STUN Binding Request
// and verifies its MESSAGE-INTEGRITY attribute in constant time.
func VerifySTUNBindingRequest(pkt, key []byte) (txID [12]byte, ok bool) {
	if !IsSTUNPacket(pkt) || len(pkt) < stunHeaderLen+4+stunMessageIntegrityLen {
		return txID, false
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != stunTypeBindReq {
		return txID, false
	}
	msgLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if stunHeaderLen+msgLen != len(pkt) || msgLen < 4+stunMessageIntegrityLen {
		return txID, false
	}
	if !verifySTUNIntegrity(pkt, key) {
		return txID, false
	}
	copy(txID[:], pkt[8:20])
	return txID, true
}

// BuildSTUNBindingResponse constructs a valid RFC 5389 STUN Binding Success Response
// containing XOR-MAPPED-ADDRESS (client's observed NAT address) and MESSAGE-INTEGRITY.
func BuildSTUNBindingResponse(key []byte, txID [12]byte, peer *net.UDPAddr) []byte {
	var xorAttr []byte
	if peer != nil {
		if ip4 := peer.IP.To4(); ip4 != nil {
			xorAttr = make([]byte, 12) // 4B hdr + 8B IPv4 XOR-MAPPED-ADDRESS
			binary.BigEndian.PutUint16(xorAttr[0:2], stunAttrXorMappedAddr)
			binary.BigEndian.PutUint16(xorAttr[2:4], 8)
			xorAttr[4] = 0x00
			xorAttr[5] = 0x01 // IPv4
			xport := uint16(peer.Port) ^ uint16(stunMagicCookie>>16)
			binary.BigEndian.PutUint16(xorAttr[6:8], xport)
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
			for i := 0; i < 4; i++ {
				xorAttr[8+i] = ip4[i] ^ cookie[i]
			}
		} else if ip16 := peer.IP.To16(); ip16 != nil {
			xorAttr = make([]byte, 24) // 4B hdr + 20B IPv6 XOR-MAPPED-ADDRESS
			binary.BigEndian.PutUint16(xorAttr[0:2], stunAttrXorMappedAddr)
			binary.BigEndian.PutUint16(xorAttr[2:4], 20)
			xorAttr[4] = 0x00
			xorAttr[5] = 0x02 // IPv6
			xport := uint16(peer.Port) ^ uint16(stunMagicCookie>>16)
			binary.BigEndian.PutUint16(xorAttr[6:8], xport)
			var mask [16]byte
			binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
			copy(mask[4:16], txID[:])
			for i := 0; i < 16; i++ {
				xorAttr[8+i] = ip16[i] ^ mask[i]
			}
		}
	}

	miAttrLen := 4 + stunMessageIntegrityLen
	bodyLen := len(xorAttr) + miAttrLen
	pkt := make([]byte, stunHeaderLen+bodyLen)
	binary.BigEndian.PutUint16(pkt[0:2], stunTypeBindResp)
	binary.BigEndian.PutUint16(pkt[2:4], uint16(bodyLen))
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	copy(pkt[stunHeaderLen:], xorAttr)

	miOff := stunHeaderLen + len(xorAttr)
	sum := stunHMAC(key, pkt[:miOff])
	binary.BigEndian.PutUint16(pkt[miOff:miOff+2], stunAttrMessageInteg)
	binary.BigEndian.PutUint16(pkt[miOff+2:miOff+4], stunMessageIntegrityLen)
	copy(pkt[miOff+4:miOff+24], sum[:])
	return pkt
}

// VerifySTUNBindingResponse validates an incoming STUN Binding Success Response,
// checks txID match, and verifies MESSAGE-INTEGRITY in constant time.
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
	// Walk STUN TLV attributes until MESSAGE-INTEGRITY (0x0008).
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
			// Temporarily adjust length field per RFC 5389 §15.4 if trailing attributes exist.
			expected := stunHMAC(key, pkt[:off])
			return hmac.Equal(expected[:], pkt[off+4:off+4+stunMessageIntegrityLen])
		}
		off += 4 + padded
	}
	return false
}
