package proto

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// RTP v2 outer header is 12 bytes and used as AEAD Additional Authenticated Data (AAD).
	// Byte 0:    0x80 (RTP v2, V=2, P=0, X=0, CC=0)
	// Byte 1:    M-bit (0x80 on sub-MTU packets) | dynamic payload type (0x60..0x7f)
	// Byte 2-3:  uint16 masked 16-bit sequence number (with RFC 3711 ROC on receiver)
	// Byte 4-7:  uint32 90 kHz 30fps-quantized RTP timestamp
	// Byte 8-11: uint32 SSRC (distinct per direction: wireSSRC for C->S, derived for S->C)
	OuterHeaderLen = 12
	AEADTagLen     = chacha20poly1305.Overhead // 16 bytes
	FrameTypeLen   = 1
	MinPacketLen   = OuterHeaderLen + FrameTypeLen + AEADTagLen

	DirClientToServer uint8 = 0x01
	DirServerToClient uint8 = 0x02
	DirRTCPC2S        uint8 = 0x03
	DirRTCPS2C        uint8 = 0x04

	// RFC 5761 RTP/RTCP mux payload types.
	RTCPTypeSR uint8 = 200 // 0xC8 Sender Report
	RTCPTypeRR uint8 = 201 // 0xC9 Receiver Report

	FrameKCP       uint8 = 0x01
	FrameUDP       uint8 = 0x02
	FrameKeepalive uint8 = 0x03
	FrameHopProbe  uint8 = 0x04
	FrameHopReq    uint8 = 0x05
	FrameHopResp   uint8 = 0x06
	FrameClose     uint8 = 0x07

	// Stream target address types (SOCKS5-compatible encoding).
	AtypIPv4   uint8 = 0x01
	AtypDomain uint8 = 0x03
	AtypIPv6   uint8 = 0x04

	// First byte inside a smux stream identifies TCP dial vs UDP-over-H2-fallback relay.
	StreamKindTCP uint8 = 0x01
	StreamKindUDP uint8 = 0x02
)

var (
	ErrShortPacket = errors.New("h2u: packet too short")
	ErrBadHeader   = errors.New("h2u: invalid outer header")
	ErrReplay      = errors.New("h2u: replayed packet")
	ErrAuthFailed  = errors.New("h2u: aead auth failed")
	ErrBadAddress  = errors.New("h2u: invalid target address")
)

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 2048)
		return &b
	},
}

// GetBuf borrows a 2048-byte buffer from the pool.
func GetBuf() *[]byte {
	return bufPool.Get().(*[]byte)
}

// PutBuf returns a borrowed buffer to the pool.
func PutBuf(b *[]byte) {
	if b != nil && cap(*b) >= 2048 {
		*b = (*b)[:2048]
		bufPool.Put(b)
	}
}

// ReplayWindow is a 2048-packet sliding replay window (matching WireGuard's window size).
type ReplayWindow struct {
	mu   sync.Mutex
	max  uint64
	bits [32]uint64 // 32 * 64 = 2048 bits
	init bool
}

const replayWindowSize = 2048

// CheckAndMark returns true if seq is fresh (not a duplicate and not too old), and marks it seen.
func (w *ReplayWindow) CheckAndMark(seq uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.init {
		w.init = true
		w.max = seq
		w.bits[0] = 1
		return true
	}

	if seq > w.max {
		shift := seq - w.max
		if shift >= replayWindowSize {
			w.bits = [32]uint64{}
		} else {
			w.shiftLeft(shift)
		}
		w.max = seq
		w.bits[0] |= 1
		return true
	}

	diff := w.max - seq
	if diff >= replayWindowSize {
		return false
	}
	word := diff / 64
	bit := diff % 64
	mask := uint64(1) << bit
	if (w.bits[word] & mask) != 0 {
		return false
	}
	w.bits[word] |= mask
	return true
}

func (w *ReplayWindow) shiftLeft(n uint64) {
	wordShift := int(n / 64)
	bitShift := n % 64
	if wordShift > 0 {
		for i := len(w.bits) - 1; i >= wordShift; i-- {
			w.bits[i] = w.bits[i-wordShift]
		}
		for i := wordShift - 1; i >= 0; i-- {
			w.bits[i] = 0
		}
	}
	if bitShift > 0 {
		for i := len(w.bits) - 1; i > 0; i-- {
			w.bits[i] = (w.bits[i] << bitShift) | (w.bits[i-1] >> (64 - bitShift))
		}
		w.bits[0] <<= bitShift
	}
}

// Codec encrypts and decrypts H2U UDP datagrams for a single (wireSSRC, epoch) key.
// Subkeys for AEAD, STUN MESSAGE-INTEGRITY, and RTP/RTCP masks are domain-separated via SHA-256.
// RTP uses distinct SSRC per direction, RFC 3711 16-bit sequence + ROC, and a 90 kHz 30fps clock.
type Codec struct {
	SessionID   uint32 // C->S wire SSRC (rotated on every hop)
	ssrcS2C     uint32 // Distinct S->C wire SSRC (derived from epoch key)
	Epoch       uint32
	PayloadType uint8
	stunKey     []byte
	startTime   time.Time
	seqBaseC2S  uint16
	tsBaseC2S   uint32
	seqBaseS2C  uint16
	tsBaseS2C   uint32
	rtcpBaseC2S uint32
	rtcpBaseS2C uint32
	aead        cipher.AEAD
	replay      ReplayWindow
	rtcpReplay  ReplayWindow

	rocMu    sync.Mutex
	rxROC    uint32
	rxMaxSeq uint16
	rxInit   bool
}

func deriveSubkey(label string, key []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(label))
	h.Write(key)
	var sum [32]byte
	h.Sum(sum[:0])
	return sum
}

// NewCodec creates a ChaCha20-Poly1305 codec from a 32-byte epoch key with domain-separated subkeys
// and randomized per-direction RTP SSRC/seq/ts bases.
func NewCodec(wireSSRC, epoch uint32, pt uint8, key []byte) (*Codec, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, fmt.Errorf("h2u: invalid key size %d", len(key))
	}
	aeadKey := deriveSubkey("h2u-aead-v3", key)
	stunSum := deriveSubkey("h2u-stun-v3", key)
	maskSum := deriveSubkey("h2u-mask-v3", key)

	aead, err := chacha20poly1305.New(aeadKey[:])
	if err != nil {
		return nil, err
	}
	stunKey := make([]byte, 32)
	copy(stunKey, stunSum[:])

	ssrcS2C := binary.BigEndian.Uint32(maskSum[20:24])
	if ssrcS2C == 0 || ssrcS2C == wireSSRC {
		ssrcS2C = wireSSRC ^ 0x5a3c96f1
		if ssrcS2C == 0 {
			ssrcS2C = 1
		}
	}

	return &Codec{
		SessionID:   wireSSRC,
		ssrcS2C:     ssrcS2C,
		Epoch:       epoch,
		PayloadType: pt,
		stunKey:     stunKey,
		startTime:   time.Now(),
		seqBaseC2S:  binary.BigEndian.Uint16(maskSum[0:2]),
		tsBaseC2S:   binary.BigEndian.Uint32(maskSum[2:6]),
		seqBaseS2C:  binary.BigEndian.Uint16(maskSum[6:8]),
		tsBaseS2C:   binary.BigEndian.Uint32(maskSum[8:12]),
		rtcpBaseC2S: binary.BigEndian.Uint32(maskSum[12:16]),
		rtcpBaseS2C: binary.BigEndian.Uint32(maskSum[16:20]),
		aead:        aead,
	}, nil
}

// STUNKey returns the domain-separated 32-byte key used for STUN MESSAGE-INTEGRITY.
func (c *Codec) STUNKey() []byte {
	return c.stunKey
}

func (c *Codec) ssrcForDir(dir uint8) uint32 {
	if dir == DirClientToServer {
		return c.SessionID
	}
	return c.ssrcS2C
}

func (c *Codec) rtpBases(dir uint8) (uint16, uint32) {
	if dir == DirClientToServer {
		return c.seqBaseC2S, c.tsBaseC2S
	}
	return c.seqBaseS2C, c.tsBaseS2C
}

// makeNonce builds a unique 12-byte AEAD nonce:
// [0]: direction (client->server or server->client)
// [1..3]: low 24 bits of epoch
// [4..11]: uint64 seq
func makeNonce(dir uint8, epoch uint32, seq uint64) [12]byte {
	var n [12]byte
	n[0] = dir
	n[1] = byte(epoch >> 16)
	n[2] = byte(epoch >> 8)
	n[3] = byte(epoch)
	binary.BigEndian.PutUint64(n[4:12], seq)
	return n
}

// Seal encodes a frame into dst (zero-alloc when cap(dst) >= OuterHeaderLen+1+len(payload)+AEADTagLen)
// using in-place encryption after the 12-byte RTP v2 outer header (real 90 kHz timestamp, 16-bit seq).
func (c *Codec) Seal(dst []byte, dir uint8, seq uint64, frameType uint8, payload []byte) []byte {
	plainLen := FrameTypeLen + len(payload)
	total := OuterHeaderLen + plainLen + AEADTagLen
	if cap(dst) < total {
		dst = make([]byte, total)
	}
	dst = dst[:total]
	seqBase, tsBase := c.rtpBases(dir)
	wireSeq := seqBase + uint16(seq)
	// Real 90 kHz video clock quantized to 33ms frames (~3000 ticks/frame, matching 30fps WebRTC video).
	frameIdx := uint32(time.Since(c.startTime).Milliseconds() / 33)
	wireTS := tsBase + frameIdx*3000

	// Set RTP Marker bit (M=1) on sub-MTU packets (end of burst/frame, like real H.264/VP8 RTP).
	ptByte := c.PayloadType
	if len(payload) < 1100 {
		ptByte |= 0x80
	}

	hdr := dst[:OuterHeaderLen]
	hdr[0] = 0x80
	hdr[1] = ptByte
	binary.BigEndian.PutUint16(hdr[2:4], wireSeq)
	binary.BigEndian.PutUint32(hdr[4:8], wireTS)
	binary.BigEndian.PutUint32(hdr[8:12], c.ssrcForDir(dir))

	// Place plaintext right after header and encrypt in-place (supported by Go AEAD).
	plain := dst[OuterHeaderLen : OuterHeaderLen+plainLen]
	plain[0] = frameType
	copy(plain[1:], payload)

	nonce := makeNonce(dir, c.Epoch, seq)
	return c.aead.Seal(hdr, nonce[:], plain, hdr)
}

// estimateSeq estimates the full 48-bit SRTP packet index from 16-bit relSeq per RFC 3711 Appendix A.
func (c *Codec) estimateSeq(relSeq uint16) uint64 {
	c.rocMu.Lock()
	defer c.rocMu.Unlock()
	if !c.rxInit {
		return uint64(relSeq)
	}
	v := c.rxROC
	if c.rxMaxSeq < 32768 {
		if int32(relSeq)-int32(c.rxMaxSeq) > 32768 {
			if v > 0 {
				v--
			}
		}
	} else {
		if int32(c.rxMaxSeq)-int32(relSeq) > 32768 {
			v++
		}
	}
	return (uint64(v) << 16) | uint64(relSeq)
}

func (c *Codec) updateROC(seq uint64) {
	c.rocMu.Lock()
	defer c.rocMu.Unlock()
	curMax := (uint64(c.rxROC) << 16) | uint64(c.rxMaxSeq)
	if !c.rxInit || seq > curMax {
		c.rxInit = true
		c.rxROC = uint32(seq >> 16)
		c.rxMaxSeq = uint16(seq)
	}
}

// OpenInPlace authenticates, checks replay, and decrypts pkt in-place (zero allocations).
// Returned payload aliases pkt.
func (c *Codec) OpenInPlace(pkt []byte, expectedDir uint8) (frameType uint8, payload []byte, seq uint64, err error) {
	if len(pkt) < MinPacketLen {
		return 0, nil, 0, ErrShortPacket
	}
	if pkt[0] != 0x80 || (pkt[1]&0x7f) != c.PayloadType {
		return 0, nil, 0, ErrBadHeader
	}
	sid := binary.BigEndian.Uint32(pkt[8:12])
	if sid != c.ssrcForDir(expectedDir) {
		return 0, nil, 0, ErrBadHeader
	}

	seqBase, _ := c.rtpBases(expectedDir)
	wireSeq := binary.BigEndian.Uint16(pkt[2:4])
	relSeq := wireSeq - seqBase
	seq = c.estimateSeq(relSeq)
	nonce := makeNonce(expectedDir, c.Epoch, seq)

	plain, err := c.aead.Open(pkt[OuterHeaderLen:OuterHeaderLen], nonce[:], pkt[OuterHeaderLen:], pkt[:OuterHeaderLen])
	if err != nil {
		return 0, nil, 0, ErrAuthFailed
	}
	if len(plain) < FrameTypeLen {
		return 0, nil, 0, ErrShortPacket
	}
	if !c.replay.CheckAndMark(seq) {
		return 0, nil, 0, ErrReplay
	}
	c.updateROC(seq)
	return plain[0], plain[1:], seq, nil
}

// IsRTCPPacket checks RFC 5761 RTP/RTCP mux header (V=2, RC=1, PT=200 SR or 201 RR).
func IsRTCPPacket(pkt []byte) bool {
	return len(pkt) >= 8+4+AEADTagLen && (pkt[0]&0xC0) == 0x80 && (pkt[1] == RTCPTypeSR || pkt[1] == RTCPTypeRR)
}

// SealRTCP encodes an RFC 3550 / RFC 3711 SRTCP-formatted Receiver Report (client->server)
// or Sender Report (server->client) with RC=1 and RFC-exact RTCP length excluding the SRTCP trailer:
//   - RR (RC=1): 32B RTCP (8B hdr + 24B report block, length=7) + 4B SRTCP index + 16B tag = 52B
//   - SR (RC=1): 52B RTCP (8B hdr + 20B sender info + 24B report block, length=12) + 4B SRTCP index + 16B tag = 72B
func (c *Codec) SealRTCP(dst []byte, dir uint8, rtcpSeq uint64, payload []byte) []byte {
	const rtcpHdrLen = 8
	const srtcpIdxLen = 4
	rtcpBodyLen := 24 // 8 + 24 = 32B RTCP RR (length = 7)
	rtcpType := RTCPTypeRR
	rtcpDir := DirRTCPC2S
	idxBase := c.rtcpBaseC2S
	if dir == DirServerToClient {
		rtcpBodyLen = 44 // 8 + 20 + 24 = 52B RTCP SR (length = 12)
		rtcpType = RTCPTypeSR
		rtcpDir = DirRTCPS2C
		idxBase = c.rtcpBaseS2C
	}
	rtcpPktLen := rtcpHdrLen + rtcpBodyLen
	total := rtcpPktLen + srtcpIdxLen + AEADTagLen
	if cap(dst) < total {
		dst = make([]byte, total)
	}
	dst = dst[:total]

	// 8-byte RFC 3550 RTCP header: V=2, P=0, RC=1 (0x81), PT=200/201, length=(rtcpPktLen/4)-1, SSRC.
	dst[0] = 0x81
	dst[1] = rtcpType
	binary.BigEndian.PutUint16(dst[2:4], uint16(rtcpPktLen/4-1))
	binary.BigEndian.PutUint32(dst[4:8], c.ssrcForDir(dir))

	// 4-byte SRTCP index with E-bit (0x80000000) placed immediately after the RTCP packet, before the tag (RFC 3711 §3.4).
	idxVal := uint32(0x80000000) | ((idxBase + uint32(rtcpSeq)) & 0x7fffffff)
	var aad [rtcpHdrLen + srtcpIdxLen]byte
	copy(aad[:rtcpHdrLen], dst[:rtcpHdrLen])
	binary.BigEndian.PutUint32(aad[rtcpHdrLen:], idxVal)

	plain := make([]byte, rtcpBodyLen)
	copy(plain, payload)
	nonce := makeNonce(rtcpDir, c.Epoch, uint64(uint32(rtcpSeq)&0x7fffffff))
	sealed := c.aead.Seal(nil, nonce[:], plain, aad[:])
	copy(dst[rtcpHdrLen:rtcpPktLen], sealed[:rtcpBodyLen])
	binary.BigEndian.PutUint32(dst[rtcpPktLen:rtcpPktLen+srtcpIdxLen], idxVal)
	copy(dst[rtcpPktLen+srtcpIdxLen:], sealed[rtcpBodyLen:])
	return dst
}

// OpenRTCPInPlace authenticates and verifies replay on an incoming RFC 3550/3711 SRTCP-formatted packet.
func (c *Codec) OpenRTCPInPlace(pkt []byte, expectedDir uint8) error {
	const rtcpHdrLen = 8
	const srtcpIdxLen = 4
	if !IsRTCPPacket(pkt) || len(pkt)%4 != 0 {
		return ErrBadHeader
	}
	expectedType := RTCPTypeRR
	rtcpDir := DirRTCPC2S
	idxBase := c.rtcpBaseC2S
	if expectedDir == DirServerToClient {
		expectedType = RTCPTypeSR
		rtcpDir = DirRTCPS2C
		idxBase = c.rtcpBaseS2C
	}
	if pkt[0] != 0x81 || pkt[1] != expectedType {
		return ErrBadHeader
	}
	tagOff := len(pkt) - AEADTagLen
	idxOff := tagOff - srtcpIdxLen
	if idxOff <= rtcpHdrLen {
		return ErrShortPacket
	}
	// RFC 3550 length covers only the RTCP packet itself (excluding SRTCP index and auth tag).
	if int(binary.BigEndian.Uint16(pkt[2:4])+1)*4 != idxOff {
		return ErrBadHeader
	}
	if binary.BigEndian.Uint32(pkt[4:8]) != c.ssrcForDir(expectedDir) {
		return ErrBadHeader
	}
	idxVal := binary.BigEndian.Uint32(pkt[idxOff:tagOff])
	if (idxVal & 0x80000000) == 0 {
		return ErrBadHeader
	}
	rtcpSeq := uint64(((idxVal & 0x7fffffff) - (idxBase & 0x7fffffff)) & 0x7fffffff)

	var aad [rtcpHdrLen + srtcpIdxLen]byte
	copy(aad[:rtcpHdrLen], pkt[:rtcpHdrLen])
	binary.BigEndian.PutUint32(aad[rtcpHdrLen:], idxVal)

	ctLen := idxOff - rtcpHdrLen
	combined := make([]byte, ctLen+AEADTagLen)
	copy(combined[:ctLen], pkt[rtcpHdrLen:idxOff])
	copy(combined[ctLen:], pkt[tagOff:])

	nonce := makeNonce(rtcpDir, c.Epoch, rtcpSeq)
	if _, err := c.aead.Open(combined[:0], nonce[:], combined, aad[:]); err != nil {
		return ErrAuthFailed
	}
	if !c.rtcpReplay.CheckAndMark(rtcpSeq) {
		return ErrReplay
	}
	return nil
}

// Open keeps backwards compatibility by decrypting into a fresh slice.
func (c *Codec) Open(pkt []byte, expectedDir uint8) (uint8, []byte, uint64, error) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	return c.OpenInPlace(cp, expectedDir)
}

// EncodeAddr appends SOCKS5-style target address (atyp + addr + port) to dst.
func EncodeAddr(dst []byte, host string, port uint16) ([]byte, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			dst = append(dst, AtypIPv4)
			dst = append(dst, ip4...)
		} else {
			dst = append(dst, AtypIPv6)
			dst = append(dst, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, ErrBadAddress
		}
		dst = append(dst, AtypDomain, byte(len(host)))
		dst = append(dst, host...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], port)
	dst = append(dst, p[:]...)
	return dst, nil
}

// DecodeAddr parses SOCKS5-style address from b and returns (host, port, bytesConsumed, err).
func DecodeAddr(b []byte) (string, uint16, int, error) {
	if len(b) < 4 {
		return "", 0, 0, ErrBadAddress
	}
	var host string
	var off int
	switch b[0] {
	case AtypIPv4:
		if len(b) < 7 {
			return "", 0, 0, ErrBadAddress
		}
		host = net.IP(b[1:5]).String()
		off = 5
	case AtypIPv6:
		if len(b) < 19 {
			return "", 0, 0, ErrBadAddress
		}
		host = net.IP(b[1:17]).String()
		off = 17
	case AtypDomain:
		n := int(b[1])
		if n == 0 || len(b) < 2+n+2 {
			return "", 0, 0, ErrBadAddress
		}
		host = string(b[2 : 2+n])
		off = 2 + n
	default:
		return "", 0, 0, fmt.Errorf("%w: unknown atyp %d", ErrBadAddress, b[0])
	}
	port := binary.BigEndian.Uint16(b[off : off+2])
	return host, port, off + 2, nil
}

// WriteAddr encodes a SOCKS5-style target address (atyp + addr + port) to w.
func WriteAddr(w io.Writer, host string, port uint16) error {
	buf, err := EncodeAddr(make([]byte, 0, 64), host, port)
	if err != nil {
		return err
	}
	_, err = w.Write(buf)
	return err
}

// ReadAddr decodes a SOCKS5-style target address from r.
func ReadAddr(r io.Reader) (string, uint16, error) {
	var hdr [1]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return "", 0, err
	}
	var host string
	switch hdr[0] {
	case AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, dom); err != nil {
			return "", 0, err
		}
		host = string(dom)
	default:
		return "", 0, fmt.Errorf("%w: unknown atyp %d", ErrBadAddress, hdr[0])
	}
	var p [2]byte
	if _, err := io.ReadFull(r, p[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(p[:]), nil
}

// EncodeUDPFrame packs [4-byte flowID][ATYP+ADDR+PORT][data] for FrameUDP (raw UDP datagram relay).
func EncodeUDPFrame(dst []byte, flowID uint32, host string, port uint16, data []byte) ([]byte, error) {
	var fid [4]byte
	binary.BigEndian.PutUint32(fid[:], flowID)
	dst = append(dst, fid[:]...)
	var err error
	dst, err = EncodeAddr(dst, host, port)
	if err != nil {
		return nil, err
	}
	dst = append(dst, data...)
	return dst, nil
}

// DecodeUDPFrame unpacks [4-byte flowID][ATYP+ADDR+PORT][data].
func DecodeUDPFrame(b []byte) (flowID uint32, host string, port uint16, data []byte, err error) {
	if len(b) < 8 {
		return 0, "", 0, nil, ErrShortPacket
	}
	flowID = binary.BigEndian.Uint32(b[:4])
	host, port, n, err := DecodeAddr(b[4:])
	if err != nil {
		return 0, "", 0, nil, err
	}
	return flowID, host, port, b[4+n:], nil
}
