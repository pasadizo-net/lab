package packet_test

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"

	"github.com/pasadizo-net/lab/internal/domain/packet"
)

func TestTCPRoundTrip(t *testing.T) {
	t.Parallel()

	src := netip.MustParseAddrPort("10.79.1.2:40000")
	dst := netip.MustParseAddrPort("198.18.2.1:443")
	raw := packet.BuildTCP(src, dst, 1000, 2000, packet.FlagFIN|packet.FlagACK, []byte("hi"))

	p, err := packet.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if p.Proto != packet.ProtoTCP || p.Src != src || p.Dst != dst || p.Seq != 1000 || p.Ack != 2000 {
		t.Fatalf("unexpected header: %+v", p)
	}

	if !p.Has(packet.FlagFIN|packet.FlagACK) || p.Has(packet.FlagSYN) {
		t.Fatalf("unexpected flags %#x", p.Flags)
	}

	if !bytes.Equal(p.Payload, []byte("hi")) {
		t.Fatalf("payload %q", p.Payload)
	}

	if !validIPChecksum(raw) {
		t.Fatal("bad IPv4 header checksum")
	}
}

func TestUDPRoundTrip(t *testing.T) {
	t.Parallel()

	src := netip.MustParseAddrPort("198.18.2.53:53")
	dst := netip.MustParseAddrPort("10.79.1.2:5353")
	raw := packet.BuildUDP(src, dst, []byte{1, 2, 3})

	p, err := packet.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if p.Proto != packet.ProtoUDP || p.Src != src || p.Dst != dst || !bytes.Equal(p.Payload, []byte{1, 2, 3}) {
		t.Fatalf("unexpected packet: %+v", p)
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()

	_, err := packet.Parse([]byte{0x45})
	if !errors.Is(err, packet.ErrTruncated) {
		t.Fatalf("short packet: %v", err)
	}

	v6 := make([]byte, 40)
	v6[0] = 0x60

	_, err = packet.Parse(v6)
	if !errors.Is(err, packet.ErrNotIPv4) {
		t.Fatalf("IPv6 packet: %v", err)
	}

	icmp := packet.BuildUDP(netip.MustParseAddrPort("10.0.0.1:1"), netip.MustParseAddrPort("10.0.0.2:2"), nil)
	icmp[9] = 1

	_, err = packet.Parse(icmp)
	if !errors.Is(err, packet.ErrUnsupported) {
		t.Fatalf("ICMP packet: %v", err)
	}
}

// validIPChecksum reports whether the IPv4 header sums to 0xffff.
func validIPChecksum(b []byte) bool {
	var s uint32
	for i := 0; i < 20; i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}

	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}

	return s == 0xffff
}
