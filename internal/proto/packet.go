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

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// RTP-like outer header is 12 bytes and used as AEAD Additional Authenticated Data (AAD).
	// Byte 0:   0x80 (RTP v2, V=2, P=0, X=0, CC=0)
	// Byte 1:   payload type (0x60..0x7f, dynamic RTP PT)
	// Byte 2-3: uint16 low bits of sequence
	// Byte 4-7: uint32 low 32 bits of sequence (looks like RTP timestamp / counter)
	// Byte 8-11: uint32 SSRC = session_id
	OuterHeaderLen = 12
	AEADTagLen     = chacha20poly1305.Overhead // 16 bytes
	FrameTypeLen   = 1
	MinPacketLen   = OuterHeaderLen + FrameTypeLen + AEADTagLen

	DirClientToServer uint8 = 0x01
	DirServerToClient uint8 = 0x02

	FrameKCP       uint8 = 0x01
	FrameUDP       uint8 = 0x02
	FrameKeepalive uint8 = 0x03
	FrameHopProbe  uint8 = 0x04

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
// RTP sequence and timestamp start from random key-derived bases (no leading zeros on the wire).
type Codec struct {
	SessionID   uint32 // Wire SSRC (rotated on every hop)
	Epoch       uint32
	PayloadType uint8
	seqBaseC2S  uint16
	tsBaseC2S   uint32
	seqBaseS2C  uint16
	tsBaseS2C   uint32
	aead        cipher.AEAD
	replay      ReplayWindow
}

const (
	rtpTSStep    uint32 = 161
	rtpTSInvStep uint32 = 0xfcd1e361 // 161 * 0xfcd1e361 == 1 (mod 2^32)
)

// NewCodec creates a ChaCha20-Poly1305 codec from a 32-byte key with randomized RTP seq/ts bases.
func NewCodec(wireSSRC, epoch uint32, pt uint8, key []byte) (*Codec, error) {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte("h2u-rtp-mask-v1"))
	h.Write(key)
	var sum [32]byte
	h.Sum(sum[:0])

	return &Codec{
		SessionID:   wireSSRC,
		Epoch:       epoch,
		PayloadType: pt,
		seqBaseC2S:  binary.BigEndian.Uint16(sum[0:2]),
		tsBaseC2S:   binary.BigEndian.Uint32(sum[2:6]),
		seqBaseS2C:  binary.BigEndian.Uint16(sum[6:8]),
		tsBaseS2C:   binary.BigEndian.Uint32(sum[8:12]),
		aead:        aead,
	}, nil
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
// using in-place encryption after the 12-byte RTP-like outer header.
func (c *Codec) Seal(dst []byte, dir uint8, seq uint64, frameType uint8, payload []byte) []byte {
	plainLen := FrameTypeLen + len(payload)
	total := OuterHeaderLen + plainLen + AEADTagLen
	if cap(dst) < total {
		dst = make([]byte, total)
	}
	dst = dst[:total]
	seqBase, tsBase := c.rtpBases(dir)
	wireSeq := seqBase + uint16(seq)
	wireTS := tsBase + uint32(seq)*rtpTSStep

	hdr := dst[:OuterHeaderLen]
	hdr[0] = 0x80
	hdr[1] = c.PayloadType
	binary.BigEndian.PutUint16(hdr[2:4], wireSeq)
	binary.BigEndian.PutUint32(hdr[4:8], wireTS)
	binary.BigEndian.PutUint32(hdr[8:12], c.SessionID)

	// Place plaintext right after header and encrypt in-place (supported by Go AEAD).
	plain := dst[OuterHeaderLen : OuterHeaderLen+plainLen]
	plain[0] = frameType
	copy(plain[1:], payload)

	nonce := makeNonce(dir, c.Epoch, uint64(uint32(seq)))
	return c.aead.Seal(hdr, nonce[:], plain, hdr)
}

// OpenInPlace authenticates, checks replay, and decrypts pkt in-place (zero allocations).
// Returned payload aliases pkt.
func (c *Codec) OpenInPlace(pkt []byte, expectedDir uint8) (frameType uint8, payload []byte, seq uint64, err error) {
	if len(pkt) < MinPacketLen {
		return 0, nil, 0, ErrShortPacket
	}
	if pkt[0] != 0x80 || pkt[1] != c.PayloadType {
		return 0, nil, 0, ErrBadHeader
	}
	sid := binary.BigEndian.Uint32(pkt[8:12])
	if sid != c.SessionID {
		return 0, nil, 0, ErrBadHeader
	}

	seqBase, tsBase := c.rtpBases(expectedDir)
	wireSeq := binary.BigEndian.Uint16(pkt[2:4])
	wireTS := binary.BigEndian.Uint32(pkt[4:8])
	seq32 := (wireTS - tsBase) * rtpTSInvStep
	if uint16(wireSeq-seqBase) != uint16(seq32) {
		return 0, nil, 0, ErrBadHeader
	}
	seq = uint64(seq32)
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
	return plain[0], plain[1:], seq, nil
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
