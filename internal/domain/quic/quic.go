// Package quic reads the ClientHello out of QUIC Initial packets, as a filter
// on the path can: the Initial keys follow from the destination connection ID
// in the clear (RFC 9001 section 5.2, RFC 9369 for version 2), so anyone who
// sees the packet can remove its protection and read its CRYPTO frames.
package quic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
)

// Versions this package decrypts.
const (
	Version1 uint32 = 0x00000001
	Version2 uint32 = 0x6b3343cf
)

const (
	headerForm     = 0x80
	fixedBit       = 0x40
	maxCIDLen      = 20
	sampleLen      = 16
	keyLen         = 16
	ivLen          = 12
	secretLen      = 32
	pnOffsetSample = 4
	maxPNLen       = 4
	initialTypeV1  = 0x00
	initialTypeV2  = 0x01
	frameCrypto    = 0x06
	frameAck       = 0x02
	frameAckECN    = 0x03
	framePing      = 0x01
	framePadding   = 0x00
	byteBits       = 8
	// maxCrypto bounds how much CRYPTO data one flow may buffer.
	maxCrypto = 64 << 10
)

// Errors returned by this package.
var (
	ErrNotInitial = errors.New("quic: not a QUIC Initial packet")
	ErrMalformed  = errors.New("quic: malformed packet")
	ErrDecrypt    = errors.New("quic: cannot decrypt Initial")
)

//nolint:gochecknoglobals // fixed salts of the QUIC specifications
var (
	saltV1 = []byte{
		0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
		0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
	}
	saltV2 = []byte{
		0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
		0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9,
	}
)

// Keys are the client Initial keys of one connection.
type Keys struct {
	Key []byte
	IV  []byte
	HP  []byte
}

// ClientKeys derives the client Initial keys for a destination connection ID.
func ClientKeys(version uint32, dcid []byte) (Keys, error) {
	salt, prefix := saltV1, "quic "
	if version == Version2 {
		salt, prefix = saltV2, "quicv2 "
	}

	initial, err := hkdf.Extract(sha256.New, dcid, salt)
	if err != nil {
		return Keys{}, errors.Join(ErrDecrypt, err)
	}

	client, err := expandLabel(initial, "client in", secretLen)
	if err != nil {
		return Keys{}, err
	}

	key, err := expandLabel(client, prefix+"key", keyLen)
	if err != nil {
		return Keys{}, err
	}

	iv, err := expandLabel(client, prefix+"iv", ivLen)
	if err != nil {
		return Keys{}, err
	}

	hp, err := expandLabel(client, prefix+"hp", keyLen)
	if err != nil {
		return Keys{}, err
	}

	return Keys{Key: key, IV: iv, HP: hp}, nil
}

// expandLabel is HKDF-Expand-Label of TLS 1.3 (RFC 8446 section 7.1) with an
// empty context.
func expandLabel(secret []byte, label string, length int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))                       //nolint:mnd // length, label length, label, context length
	info = binary.BigEndian.AppendUint16(info, uint16(length)) //nolint:gosec // lengths here are at most 32
	info = append(info, byte(len(full)))                       //nolint:gosec // labels here are below 20 bytes
	info = append(info, full...)
	info = append(info, 0)

	out, err := hkdf.Expand(sha256.New, secret, string(info), length)
	if err != nil {
		return nil, errors.Join(ErrDecrypt, err)
	}

	return out, nil
}

// IsLongHeader reports whether a datagram starts with a QUIC long header of a
// version this package knows.
func IsLongHeader(b []byte) bool {
	if len(b) < 5 || b[0]&headerForm == 0 || b[0]&fixedBit == 0 {
		return false
	}

	v := binary.BigEndian.Uint32(b[1:5])

	return v == Version1 || v == Version2
}

// Frame is a CRYPTO frame: Data belongs at Offset of the CRYPTO stream.
type Frame struct {
	Offset uint64
	Data   []byte
}

// Frames decrypts every client Initial packet coalesced in a datagram and
// returns their CRYPTO frames.
func Frames(datagram []byte) ([]Frame, error) {
	var frames []Frame

	found := false

	for len(datagram) > 0 && IsLongHeader(datagram) {
		pkt, rest, isInitial, err := splitPacket(datagram)
		if err != nil {
			return nil, err
		}

		datagram = rest

		if !isInitial {
			continue
		}

		payload, err := decrypt(pkt)
		if err != nil {
			return nil, err
		}

		found = true

		f, err := cryptoFrames(payload)
		if err != nil {
			return nil, err
		}

		frames = append(frames, f...)
	}

	if !found {
		return nil, ErrNotInitial
	}

	return frames, nil
}

// header is the parsed long header of one packet.
type header struct {
	version  uint32
	dcid     []byte
	pnOffset int
	// end is where the packet ends in the datagram.
	end int
}

func splitPacket(b []byte) ([]byte, []byte, bool, error) {
	h, isInitial, err := parseHeader(b)
	if err != nil {
		return nil, nil, false, err
	}

	if !isInitial {
		return nil, b[h.end:], false, nil
	}

	return b[:h.end], b[h.end:], true, nil
}

func parseHeader(b []byte) (header, bool, error) {
	h := header{version: binary.BigEndian.Uint32(b[1:5]), dcid: nil, pnOffset: 0, end: 0}

	typ := (b[0] >> 4) & 0x03 //nolint:mnd // long packet type bits

	initialType := byte(initialTypeV1)
	if h.version == Version2 {
		initialType = initialTypeV2
	}

	pos := 5

	dcid, ok := lengthPrefixed(b, &pos, maxCIDLen)
	if !ok {
		return h, false, ErrMalformed
	}

	h.dcid = dcid

	if _, ok := lengthPrefixed(b, &pos, maxCIDLen); !ok {
		return h, false, ErrMalformed
	}

	if typ == initialType {
		tokenLen, ok := varint(b, &pos)
		if !ok || remaining(b, pos) < tokenLen {
			return h, false, ErrMalformed
		}

		pos += int(tokenLen) //nolint:gosec // bounded by the datagram length above
	}

	length, ok := varint(b, &pos)
	if !ok || remaining(b, pos) < length {
		return h, false, ErrMalformed
	}

	h.pnOffset = pos
	h.end = pos + int(length) //nolint:gosec // bounded by the datagram length above

	return h, typ == initialType, nil
}

func lengthPrefixed(b []byte, pos *int, limit int) ([]byte, bool) {
	if *pos >= len(b) {
		return nil, false
	}

	n := int(b[*pos])
	*pos++

	if n > limit || *pos+n > len(b) {
		return nil, false
	}

	v := b[*pos : *pos+n]
	*pos += n

	return v, true
}

// remaining returns how many bytes of b follow pos.
func remaining(b []byte, pos int) uint64 {
	return uint64(len(b) - pos) //nolint:gosec // callers keep pos within b
}

// varint reads a QUIC variable-length integer (RFC 9000 section 16).
func varint(b []byte, pos *int) (uint64, bool) {
	if *pos >= len(b) {
		return 0, false
	}

	n := 1 << (b[*pos] >> 6) //nolint:mnd // the two high bits give the length
	if *pos+n > len(b) {
		return 0, false
	}

	v := uint64(b[*pos] & 0x3f) //nolint:mnd // the low six bits start the value
	for i := 1; i < n; i++ {
		v = v<<byteBits | uint64(b[*pos+i])
	}

	*pos += n

	return v, true
}

func decrypt(pkt []byte) ([]byte, error) {
	h, _, err := parseHeader(pkt)
	if err != nil {
		return nil, err
	}

	keys, err := ClientKeys(h.version, h.dcid)
	if err != nil {
		return nil, err
	}

	hdr, pn, err := unprotect(pkt, h, keys.HP)
	if err != nil {
		return nil, err
	}

	aesBlock, err := aes.NewCipher(keys.Key)
	if err != nil {
		return nil, errors.Join(ErrDecrypt, err)
	}

	aead, err := cipher.NewGCM(aesBlock)
	if err != nil {
		return nil, errors.Join(ErrDecrypt, err)
	}

	// The packet number, left-padded, is XORed into the IV.
	var pnBytes [8]byte

	binary.BigEndian.PutUint64(pnBytes[:], pn)

	nonce := slices.Clone(keys.IV)
	tail := nonce[len(nonce)-len(pnBytes):]

	for i, b := range pnBytes {
		tail[i] ^= b
	}

	plain, err := aead.Open(nil, nonce, pkt[len(hdr):h.end], hdr)
	if err != nil {
		return nil, errors.Join(ErrDecrypt, err)
	}

	return plain, nil
}

// unprotect removes header protection (RFC 9001 section 5.4): it returns
// the clear header, which is the AEAD's additional data, and the packet
// number.
func unprotect(pkt []byte, h header, hpKey []byte) ([]byte, uint64, error) {
	if h.pnOffset+pnOffsetSample+sampleLen > len(pkt) {
		return nil, 0, ErrMalformed
	}

	block, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, 0, errors.Join(ErrDecrypt, err)
	}

	mask := make([]byte, sampleLen)
	block.Encrypt(mask, pkt[h.pnOffset+pnOffsetSample:h.pnOffset+pnOffsetSample+sampleLen])

	hdr := slices.Clone(pkt[:h.pnOffset+maxPNLen])
	hdr[0] ^= mask[0] & 0x0f      //nolint:mnd // long headers protect the low four bits
	pnLen := int(hdr[0]&0x03) + 1 //nolint:mnd // packet number length minus one

	var pn uint64

	pnMask := mask[1 : 1+maxPNLen]
	pnField := hdr[h.pnOffset : h.pnOffset+pnLen]

	for i := range pnField {
		pnField[i] ^= pnMask[i]
		pn = pn<<byteBits | uint64(pnField[i])
	}

	return hdr[:h.pnOffset+pnLen], pn, nil
}

// cryptoFrames reads the frames of an Initial payload. Only the frames an
// Initial may carry are understood; anything else ends the walk.
func cryptoFrames(p []byte) ([]Frame, error) {
	var frames []Frame

	pos := 0
	for pos < len(p) {
		typ := p[pos]

		switch typ {
		case framePadding, framePing:
			pos++
		case frameAck, frameAckECN:
			pos++
			if !skipAck(p, &pos, typ == frameAckECN) {
				return nil, ErrMalformed
			}
		case frameCrypto:
			pos++

			off, ok1 := varint(p, &pos)
			n, ok2 := varint(p, &pos)

			if !ok1 || !ok2 || remaining(p, pos) < n {
				return nil, ErrMalformed
			}

			frames = append(frames, Frame{Offset: off, Data: p[pos : pos+int(n)]}) //nolint:gosec // bounded above
			pos += int(n)                                                          //nolint:gosec // bounded above
		default:
			return frames, nil
		}
	}

	return frames, nil
}

// skipAck skips an ACK frame (RFC 9000 section 19.3) after its type byte.
func skipAck(p []byte, pos *int, ecn bool) bool {
	// Largest acknowledged, ACK delay, then the range count.
	for range 2 {
		if _, ok := varint(p, pos); !ok {
			return false
		}
	}

	ranges, ok := varint(p, pos)
	if !ok || ranges > uint64(len(p)) {
		return false
	}

	// The first range, then a gap and a length per further range, then the
	// three ECN counts of an ACK_ECN frame.
	fields := 1 + 2*ranges //nolint:mnd // gap and length per range
	if ecn {
		fields += 3
	}

	for range fields {
		if _, ok := varint(p, pos); !ok {
			return false
		}
	}

	return true
}

// Assembler collects CRYPTO frames of one connection in any order and tells
// when the ClientHello is complete.
type Assembler struct {
	frames []Frame
	size   int
}

// Add stores frames. It returns false when the flow buffered too much.
func (a *Assembler) Add(frames []Frame) bool {
	for _, f := range frames {
		a.size += len(f.Data)
		if a.size > maxCrypto {
			return false
		}

		a.frames = append(a.frames, f)
	}

	return true
}

// Contiguous returns the CRYPTO stream from offset zero as far as it is known
// without a gap.
func (a *Assembler) Contiguous() []byte {
	sorted := slices.Clone(a.frames)
	slices.SortFunc(sorted, func(x, y Frame) int {
		switch {
		case x.Offset < y.Offset:
			return -1
		case x.Offset > y.Offset:
			return 1
		default:
			return 0
		}
	})

	var out []byte

	for _, f := range sorted {
		end := f.Offset + uint64(len(f.Data))
		if f.Offset > uint64(len(out)) {
			break
		}

		if end > uint64(len(out)) {
			out = append(out, f.Data[uint64(len(out))-f.Offset:]...)
		}
	}

	return out
}

// Started reports whether any CRYPTO frame was added.
func (a *Assembler) Started() bool {
	return len(a.frames) > 0
}
