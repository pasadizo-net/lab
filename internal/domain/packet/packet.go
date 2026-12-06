// Package packet parses and builds the IPv4, TCP and UDP headers the filter
// reads and the packets it forges (DNS answers, FIN and RST segments).
//
// The lab is IPv4 only, as the house is: an IPv6 packet is reported as
// unsupported and the filter lets it through untouched.
package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// Protocol numbers the filter knows.
const (
	ProtoTCP = 6
	ProtoUDP = 17
)

// TCP flag bits.
const (
	FlagFIN = 0x01
	FlagSYN = 0x02
	FlagRST = 0x04
	FlagPSH = 0x08
	FlagACK = 0x10
)

const (
	ipv4HeaderLen = 20
	tcpHeaderLen  = 20
	udpHeaderLen  = 8
	defaultTTL    = 64
	ipv4Version   = 4
	tcpWindow     = 65535
	dontFragment  = 0x4000
	// wordBytes is the unit of the IHL and data-offset fields.
	wordBytes = 4
	// pseudoHeaderLen is the size of the IPv4 pseudo-header of a checksum.
	pseudoHeaderLen = 12
	lowNibble       = 0x0f
	byteBits        = 8
	allOnes16       = 0xffff
	nibbleShift     = 4
	carryShift      = 16
)

// Errors returned by Parse.
var (
	ErrTruncated   = errors.New("packet: truncated")
	ErrNotIPv4     = errors.New("packet: not IPv4")
	ErrUnsupported = errors.New("packet: unsupported transport protocol")
)

// Packet is a parsed IPv4 packet carrying TCP or UDP.
type Packet struct {
	// Proto is ProtoTCP or ProtoUDP.
	Proto uint8
	// Src and Dst are the endpoints of the packet.
	Src netip.AddrPort
	Dst netip.AddrPort
	// Seq, Ack and Flags are set for TCP only.
	Seq   uint32
	Ack   uint32
	Flags uint8
	// Payload is the transport payload. It aliases the buffer given to Parse.
	Payload []byte
}

// Has reports whether every flag in mask is set.
func (p Packet) Has(mask uint8) bool {
	return p.Flags&mask == mask
}

// Parse reads an IPv4 packet with a TCP or UDP header.
func Parse(b []byte) (Packet, error) {
	var p Packet

	if len(b) < ipv4HeaderLen {
		return p, ErrTruncated
	}

	if b[0]>>nibbleShift != ipv4Version {
		return p, ErrNotIPv4
	}

	ihl := int(b[0]&lowNibble) * wordBytes
	total := int(binary.BigEndian.Uint16(b[2:4]))

	if ihl < ipv4HeaderLen || total < ihl || len(b) < total {
		return p, ErrTruncated
	}

	src := netip.AddrFrom4([4]byte(b[12:16]))
	dst := netip.AddrFrom4([4]byte(b[16:20]))
	l4 := b[ihl:total]
	p.Proto = b[9]

	switch p.Proto {
	case ProtoTCP:
		if len(l4) < tcpHeaderLen {
			return p, ErrTruncated
		}

		off := int(l4[12]>>nibbleShift) * wordBytes
		if off < tcpHeaderLen || off > len(l4) {
			return p, ErrTruncated
		}

		p.Src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(l4[0:2]))
		p.Dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(l4[2:4]))
		p.Seq = binary.BigEndian.Uint32(l4[4:8])
		p.Ack = binary.BigEndian.Uint32(l4[8:12])
		p.Flags = l4[13]
		p.Payload = l4[off:]
	case ProtoUDP:
		if len(l4) < udpHeaderLen {
			return p, ErrTruncated
		}

		p.Src = netip.AddrPortFrom(src, binary.BigEndian.Uint16(l4[0:2]))
		p.Dst = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(l4[2:4]))
		p.Payload = l4[udpHeaderLen:]
	default:
		return p, fmt.Errorf("%w: %d", ErrUnsupported, p.Proto)
	}

	return p, nil
}

// BuildTCP builds an IPv4 TCP segment with valid checksums.
func BuildTCP(src, dst netip.AddrPort, seq, ack uint32, flags uint8, payload []byte) []byte {
	l4 := make([]byte, tcpHeaderLen+len(payload))
	binary.BigEndian.PutUint16(l4[0:2], src.Port())
	binary.BigEndian.PutUint16(l4[2:4], dst.Port())
	binary.BigEndian.PutUint32(l4[4:8], seq)
	binary.BigEndian.PutUint32(l4[8:12], ack)
	l4[12] = (tcpHeaderLen / wordBytes) << nibbleShift
	l4[13] = flags
	binary.BigEndian.PutUint16(l4[14:16], tcpWindow)
	copy(l4[tcpHeaderLen:], payload)
	binary.BigEndian.PutUint16(l4[16:18], transportChecksum(src.Addr(), dst.Addr(), ProtoTCP, l4))

	return wrap(src.Addr(), dst.Addr(), ProtoTCP, l4)
}

// BuildUDP builds an IPv4 UDP datagram with valid checksums.
func BuildUDP(src, dst netip.AddrPort, payload []byte) []byte {
	l4 := make([]byte, udpHeaderLen+len(payload))
	binary.BigEndian.PutUint16(l4[0:2], src.Port())
	binary.BigEndian.PutUint16(l4[2:4], dst.Port())
	binary.BigEndian.PutUint16(l4[4:6], uint16(len(l4))) //nolint:gosec // a forged datagram is far below 64 KiB
	copy(l4[udpHeaderLen:], payload)

	sum := transportChecksum(src.Addr(), dst.Addr(), ProtoUDP, l4)
	if sum == 0 {
		sum = allOnes16
	}

	binary.BigEndian.PutUint16(l4[6:8], sum)

	return wrap(src.Addr(), dst.Addr(), ProtoUDP, l4)
}

func wrap(src, dst netip.Addr, proto uint8, l4 []byte) []byte {
	b := make([]byte, ipv4HeaderLen+len(l4))
	b[0] = ipv4Version<<nibbleShift | ipv4HeaderLen/wordBytes
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b))) //nolint:gosec // a forged packet is far below 64 KiB
	binary.BigEndian.PutUint16(b[6:8], dontFragment)
	b[8] = defaultTTL
	b[9] = proto
	s, d := src.As4(), dst.As4()
	copy(b[12:16], s[:])
	copy(b[16:20], d[:])
	binary.BigEndian.PutUint16(b[10:12], checksum(b[:ipv4HeaderLen], 0))
	copy(b[ipv4HeaderLen:], l4)

	return b
}

func transportChecksum(src, dst netip.Addr, proto uint8, l4 []byte) uint16 {
	s, d := src.As4(), dst.As4()
	pseudo := make([]byte, 0, pseudoHeaderLen)
	pseudo = append(pseudo, s[:]...)
	pseudo = append(pseudo, d[:]...)
	pseudo = append(pseudo, 0, proto)
	pseudo = binary.BigEndian.AppendUint16(pseudo, uint16(len(l4))) //nolint:gosec // bounded by the packet size

	return checksum(l4, sum(pseudo, 0))
}

// checksum folds the one's complement sum of b, started at initial.
func checksum(b []byte, initial uint32) uint16 {
	s := sum(b, initial)
	for s>>carryShift != 0 {
		s = s&allOnes16 + s>>carryShift
	}

	return ^uint16(s)
}

func sum(b []byte, s uint32) uint32 {
	for len(b) >= 2 {
		s += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}

	if len(b) == 1 {
		s += uint32(b[0]) << byteBits
	}

	return s
}
