package filter_test

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base32"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pasadizo-net/lab/internal/domain/dnsforge"
	"github.com/pasadizo-net/lab/internal/domain/filter"
	"github.com/pasadizo-net/lab/internal/domain/packet"
	"github.com/pasadizo-net/lab/internal/domain/profile"
	"golang.org/x/net/dns/dnsmessage"
)

var (
	client = netip.MustParseAddrPort("10.79.1.2:40000")
	web    = netip.MustParseAddrPort("198.18.2.1:443")
	grey   = netip.MustParseAddrPort("198.19.0.1:443")
	t0     = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
)

const isn = 1000

// hello returns a real ClientHello record for name, written by crypto/tls.
func hello(t *testing.T, name string) []byte {
	t.Helper()

	c, s := net.Pipe()

	go func() {
		conn := tls.Client(c, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12})
		_ = conn.HandshakeContext(t.Context())
	}()

	head := make([]byte, 5)
	_, err := io.ReadFull(s, head)
	if err != nil {
		t.Fatal(err)
	}

	body := make([]byte, int(binary.BigEndian.Uint16(head[3:])))
	_, err = io.ReadFull(s, body)
	if err != nil {
		t.Fatal(err)
	}

	_ = s.Close()
	_ = c.Close()

	record := make([]byte, 0, len(head)+len(body))

	return append(append(record, head...), body...)
}

func load(t *testing.T, name string, edit func(*profile.Profile)) profile.Profile {
	t.Helper()

	p, err := profile.Load(name, func(n string) ([]byte, error) {
		return os.ReadFile("../../../configs/profiles/" + n + ".toml")
	})
	if err != nil {
		t.Fatal(err)
	}

	if edit != nil {
		edit(&p)
	}

	return p
}

func engine(t *testing.T, name string, edit func(*profile.Profile)) *filter.Engine {
	t.Helper()

	return filter.New(filter.Config{Profile: load(t, name, edit), Random: func() float64 { return 0 }})
}

func syn(e *filter.Engine, dst netip.AddrPort, at time.Time) filter.Verdict {
	v, _ := e.Packet(at, filter.Up, packet.BuildTCP(client, dst, isn, 0, packet.FlagSYN, nil))
	_, _ = e.Packet(at, filter.Down, packet.BuildTCP(dst, client, 5000, isn+1, packet.FlagSYN|packet.FlagACK, nil))

	return v
}

// send sends data from the client in segments of the given sizes and returns
// the verdict of each segment.
func send(e *filter.Engine, dst netip.AddrPort, at time.Time, data []byte, sizes ...int) ([]filter.Verdict, [][]byte) {
	out := make([]filter.Verdict, 0, len(sizes))

	var injected [][]byte

	seq := uint32(isn + 1)

	for _, n := range sizes {
		n = min(n, len(data))
		v, inj := e.Packet(at, filter.Up, packet.BuildTCP(client, dst, seq, 5001, packet.FlagACK|packet.FlagPSH, data[:n]))
		out = append(out, v)
		injected = append(injected, inj...)
		seq += uint32(n)
		data = data[n:]
	}

	return out, injected
}

func kinds(e *filter.Engine) map[filter.Kind]uint64 {
	return e.Stats().Kinds
}

func TestSplitHelloBlocked(t *testing.T) {
	t.Parallel()

	e := engine(t, "sni-filter", nil)
	h := hello(t, "www.blocked.example")

	if v := syn(e, web, t0); !v.Accept || v.Mark != filter.MarkNone {
		t.Fatalf("SYN verdict %+v", v)
	}

	verdicts, _ := send(e, web, t0, h, 3, 60, len(h))
	for i, v := range verdicts[:2] {
		if !v.Accept || v.Mark != filter.MarkNone {
			t.Fatalf("segment %d decided early: %+v", i, v)
		}
	}

	if v := verdicts[2]; v.Accept || v.Mark != filter.MarkBlock {
		t.Fatalf("hello not blocked: %+v", v)
	}

	if kinds(e)[filter.KindSNIBlock] != 1 {
		t.Fatalf("events %v", kinds(e))
	}
}

func TestOutOfOrderSegments(t *testing.T) {
	t.Parallel()

	e := engine(t, "sni-filter", nil)
	h := hello(t, "blocked.example")
	syn(e, web, t0)

	// The second half arrives first.
	half := len(h) / 2
	v, _ := e.Packet(t0, filter.Up, packet.BuildTCP(client, web, isn+1+uint32(half), 5001, packet.FlagACK, h[half:]))

	if v.Mark != filter.MarkNone {
		t.Fatalf("decided on the second half: %+v", v)
	}

	v, _ = e.Packet(t0, filter.Up, packet.BuildTCP(client, web, isn+1, 5001, packet.FlagACK, h[:half]))
	if v.Mark != filter.MarkBlock {
		t.Fatalf("reassembled hello not blocked: %+v", v)
	}
}

func TestCurlFixtureBlocked(t *testing.T) {
	t.Parallel()

	h, err := os.ReadFile("../tlsinfo/testdata/curl-clienthello.bin")
	if err != nil {
		t.Fatal(err)
	}

	e := engine(t, "sni-filter", nil)
	syn(e, web, t0)

	verdicts, _ := send(e, web, t0, h, 1448, 1448)
	if verdicts[0].Mark != filter.MarkNone || verdicts[1].Mark != filter.MarkBlock {
		t.Fatalf("verdicts %+v", verdicts)
	}

	if ev := e.Events(); len(ev) == 0 || ev[0].SNI != "blocked.example" || ev[0].JA4 == "" {
		t.Fatalf("events %+v", ev)
	}
}

func TestResetAction(t *testing.T) {
	t.Parallel()

	e := engine(t, "sni-filter", func(p *profile.Profile) { p.SNI.Action = profile.BlockReset })
	h := hello(t, "blocked.example")
	syn(e, web, t0)

	_, injected := send(e, web, t0, h, len(h))
	if len(injected) != 2 {
		t.Fatalf("injected %d packets", len(injected))
	}

	toClient, err := packet.Parse(injected[0])
	if err != nil {
		t.Fatal(err)
	}

	if toClient.Dst != client || toClient.Src != web || !toClient.Has(packet.FlagRST) || toClient.Seq != 5001 {
		t.Fatalf("RST to client %+v", toClient)
	}
}

func TestAllowedNamePasses(t *testing.T) {
	t.Parallel()

	e := engine(t, "sni-filter", nil)
	syn(e, web, t0)

	h := hello(t, "www.allowed.example")
	if v, _ := send(e, web, t0, h, len(h)); v[0].Mark != filter.MarkPass || !v[0].Accept {
		t.Fatalf("verdict %+v", v[0])
	}
}

func TestGreyRangeCutAfterSixPackets(t *testing.T) {
	t.Parallel()

	e := engine(t, "sni-filter", nil)
	syn(e, grey, t0) // packets 1 and 2

	h := hello(t, "grey.example")
	if v, _ := send(e, grey, t0, h, len(h)); v[0].Mark != filter.MarkNone || !v[0].Accept {
		t.Fatalf("grey hello verdict %+v", v[0]) // packet 3
	}

	var last filter.Verdict

	for i := range 4 { // packets 4 to 7
		last, _ = e.Packet(t0, filter.Down, packet.BuildTCP(grey, client, 5001+uint32(i), isn+1, packet.FlagACK, []byte("x")))
		if i < 3 && !last.Accept {
			t.Fatalf("packet %d dropped early", 4+i)
		}
	}

	if last.Accept || last.Mark != filter.MarkBlock || kinds(e)[filter.KindGreyCut] != 1 {
		t.Fatalf("seventh packet %+v, events %v", last, kinds(e))
	}

	// An allowed name on the same range passes.
	e2 := engine(t, "sni-filter", nil)
	syn(e2, grey, t0)

	h2 := hello(t, "cdn-allowed.example")
	if v, _ := send(e2, grey, t0, h2, len(h2)); v[0].Mark != filter.MarkPass {
		t.Fatalf("allowed grey name %+v", v[0])
	}
}

func TestMismatchEOF(t *testing.T) {
	t.Parallel()

	e := engine(t, "reality-mismatch", nil)
	syn(e, web, t0)

	h := hello(t, "www.famous.example")
	if v, _ := send(e, web, t0.Add(42*time.Millisecond), h, len(h)); v[0].Mark != filter.MarkNone || !v[0].Accept {
		t.Fatalf("mismatched hello verdict %+v", v[0])
	}

	if out := e.Tick(t0.Add(169 * time.Millisecond)); len(out) != 0 {
		t.Fatal("EOF before 170 ms")
	}

	out := e.Tick(t0.Add(170 * time.Millisecond))
	if len(out) != 2 {
		t.Fatalf("EOF injected %d packets", len(out))
	}

	fin, err := packet.Parse(out[0])
	if err != nil {
		t.Fatal(err)
	}

	if fin.Dst != client || !fin.Has(packet.FlagFIN) || fin.Seq != 5001 || fin.Ack != isn+1+uint32(len(h)) {
		t.Fatalf("FIN %+v", fin)
	}

	late := packet.BuildTCP(client, web, 1, 1, packet.FlagACK, []byte("x"))
	if v, _ := e.Packet(t0.Add(200*time.Millisecond), filter.Up, late); v.Accept {
		t.Fatal("flow not blocked after the EOF")
	}

	// The same name at its own address is fine.
	e2 := engine(t, "reality-mismatch", nil)
	home := netip.MustParseAddrPort("198.18.3.1:443")
	syn(e2, home, t0)

	if v, _ := send(e2, home, t0, h, len(h)); v[0].Mark != filter.MarkPass {
		t.Fatalf("matching address %+v", v[0])
	}
}

func dnsQuery(t *testing.T, name string) []byte {
	t.Helper()

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 7, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{
		Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET,
	})

	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}

	return out
}

func TestDNSForgeWithinTwoMilliseconds(t *testing.T) {
	t.Parallel()

	e := engine(t, "dns-forge", nil)
	resolver := netip.MustParseAddrPort("198.18.2.53:53")
	src := netip.MustParseAddrPort("10.79.1.2:5300")

	v, now := e.Packet(t0, filter.Up, packet.BuildUDP(src, resolver, dnsQuery(t, "www.blocked.example.")))
	if !v.Accept || v.Mark != filter.MarkNone || len(now) != 0 {
		t.Fatalf("query verdict %+v, %d sent at once", v, len(now))
	}

	if out := e.Tick(t0.Add(time.Millisecond)); len(out) != 0 {
		t.Fatal("answer sent before the delay")
	}

	out := e.Tick(t0.Add(2 * time.Millisecond))
	if len(out) != 1 {
		t.Fatalf("%d answers", len(out))
	}

	p, err := packet.Parse(out[0])
	if err != nil || p.Src != resolver || p.Dst != src {
		t.Fatalf("answer %+v %v", p, err)
	}

	_, err = dnsforge.Parse(p.Payload)
	if err == nil {
		t.Fatal("answer parses as a query")
	}

	// Another name is not forged.
	_, _ = e.Packet(t0, filter.Up, packet.BuildUDP(src, resolver, dnsQuery(t, "www.allowed.example.")))
	if out := e.Tick(t0.Add(time.Second)); len(out) != 0 {
		t.Fatal("allowed name forged")
	}
}

func quicDatagrams(t *testing.T) [][]byte {
	t.Helper()

	b, err := os.ReadFile("../quic/testdata/curl-initial.bin")
	if err != nil {
		t.Fatal(err)
	}

	var out [][]byte

	for len(b) > 2 {
		n := int(binary.BigEndian.Uint16(b))
		out = append(out, b[2:2+n])
		b = b[2+n:]
	}

	return out
}

func TestQUICInitialBlocked(t *testing.T) {
	t.Parallel()

	e := engine(t, "sni-filter", func(p *profile.Profile) { p.SNI.Block = []string{"example.com"} })
	dst := netip.MustParseAddrPort("198.18.2.1:443")
	grams := quicDatagrams(t)

	v, _ := e.Packet(t0, filter.Up, packet.BuildUDP(client, dst, grams[0]))
	if !v.Accept || v.Mark != filter.MarkNone {
		t.Fatalf("first Initial decided: %+v", v)
	}

	v, _ = e.Packet(t0, filter.Up, packet.BuildUDP(client, dst, grams[1]))
	if v.Accept || v.Mark != filter.MarkBlock {
		t.Fatalf("second Initial not blocked: %+v", v)
	}

	ev := e.Events()
	if len(ev) < 1 || ev[0].Kind != filter.KindQUIC || ev[0].SNI != "www.example.com" ||
		!strings.HasPrefix(ev[0].JA4, "q") {
		t.Fatalf("events %+v", ev)
	}
}

func random(n int) []byte {
	var out []byte

	block := sha256.Sum256([]byte("lab"))
	for len(out) < n {
		out = append(out, block[:]...)
		block = sha256.Sum256(block[:])
	}

	return out[:n]
}

func TestQUICBlockedDropsUnknownUDP(t *testing.T) {
	t.Parallel()

	e := engine(t, "quic-blocked", nil)
	dst := netip.MustParseAddrPort("198.18.1.1:8443")

	v, _ := e.Packet(t0, filter.Up, packet.BuildUDP(client, dst, random(1200)))
	if v.Accept || v.Mark != filter.MarkBlock {
		t.Fatalf("unknown UDP verdict %+v", v)
	}

	resolver := netip.MustParseAddrPort("198.18.2.53:53")
	if v, _ := e.Packet(t0, filter.Up, packet.BuildUDP(client, resolver, dnsQuery(t, "a.example."))); !v.Accept {
		t.Fatal("DNS dropped")
	}
}

func TestQUICCapped(t *testing.T) {
	t.Parallel()

	e := engine(t, "quic-capped", nil)
	dst := netip.MustParseAddrPort("198.18.1.1:8443")
	payload := random(1200)

	first, _ := e.Packet(t0, filter.Up, packet.BuildUDP(client, dst, payload))
	if !first.Accept || first.Mark != filter.MarkCap {
		t.Fatalf("first datagram %+v", first)
	}

	passed := 1

	for range 100 {
		if v, _ := e.Packet(t0, filter.Up, packet.BuildUDP(client, dst, payload)); v.Accept {
			passed++
		}
	}

	// A 1.5 Mbit/s cap holds a tenth of a second, 18750 bytes: 15 datagrams
	// of 1200 bytes.
	if passed != 15 {
		t.Fatalf("%d datagrams passed at once", passed)
	}

	// One second refills the bucket.
	if v, _ := e.Packet(t0.Add(time.Second), filter.Up, packet.BuildUDP(client, dst, payload)); !v.Accept {
		t.Fatal("bucket not refilled")
	}
}

func TestFullyEncrypted(t *testing.T) {
	t.Parallel()

	e := engine(t, "fully-encrypted", nil)
	syn(e, web, t0)

	if v, _ := send(e, web, t0, random(300), 300); v[0].Accept || v[0].Mark != filter.MarkBlock {
		t.Fatalf("random payload %+v", v[0])
	}

	e2 := engine(t, "fully-encrypted", nil)
	syn(e2, web, t0)

	h := hello(t, "www.allowed.example")
	if v, _ := send(e2, web, t0, h, len(h)); v[0].Mark != filter.MarkPass {
		t.Fatalf("TLS hello %+v", v[0])
	}
}

func TestShutdownAllowlist(t *testing.T) {
	t.Parallel()

	e := engine(t, "shutdown-allowlist", nil)

	if v := syn(e, netip.MustParseAddrPort("198.18.2.1:80"), t0); v.Accept || v.Mark != filter.MarkBlock {
		t.Fatalf("SYN to port 80: %+v", v)
	}

	syn(e, web, t0)

	h := hello(t, "www.allowed.example")
	if v, _ := send(e, web, t0, h, len(h)); v[0].Mark != filter.MarkPass {
		t.Fatalf("allowed name %+v", v[0])
	}

	other := netip.MustParseAddrPort("198.18.1.1:443")
	syn(e, other, t0)

	h2 := hello(t, "exit.lab.example")
	if v, _ := send(e, other, t0, h2, len(h2)); v[0].Accept {
		t.Fatalf("name outside the list passed: %+v", v[0])
	}

	udp := packet.BuildUDP(client, netip.MustParseAddrPort("198.18.1.1:8443"), random(100))
	if v, _ := e.Packet(t0, filter.Up, udp); v.Accept {
		t.Fatal("UDP passed")
	}
}

func TestCleanLinePassesEverything(t *testing.T) {
	t.Parallel()

	e := engine(t, "zitel", nil)
	syn(e, web, t0)

	h := hello(t, "blocked.example")
	if v, _ := send(e, web, t0, h, len(h)); v[0].Mark != filter.MarkPass {
		t.Fatalf("verdict %+v", v[0])
	}

	stray := packet.BuildTCP(netip.MustParseAddrPort("1.2.3.4:443"), client, 1, 1, packet.FlagACK, nil)
	if v, _ := e.Packet(t0, filter.Down, stray); !v.Accept {
		t.Fatal("unknown download dropped")
	}

	if s := e.Stats(); s.Flows != 1 || s.Packets != 4 {
		t.Fatalf("stats %+v", s)
	}
}

func TestPlainHTTPPassesAfterFirstSegment(t *testing.T) {
	t.Parallel()

	e := engine(t, "sni-filter", nil)
	dst := netip.MustParseAddrPort("198.18.2.1:80")
	syn(e, dst, t0)

	if v, _ := send(e, dst, t0, []byte("GET / HTTP/1.1\r\n\r\n"), 18); v[0].Mark != filter.MarkPass {
		t.Fatalf("HTTP verdict %+v", v[0])
	}
}

func TestICMPOnlyCutsFlowsAfterSixPackets(t *testing.T) {
	t.Parallel()

	e := engine(t, "icmp-only", nil)
	syn(e, web, t0)

	// Two of six are the handshake; the hello is cut in the middle, as a
	// plain TCP socket stalled after a few kilobytes in the report.
	h := hello(t, "www.allowed.example")
	verdicts, _ := send(e, web, t0, h, 100, 100, 100, 100, 100)

	for i, v := range verdicts[:4] {
		if !v.Accept || v.Mark != filter.MarkNone {
			t.Fatalf("packet %d cut early: %+v", i+3, v)
		}
	}

	if v := verdicts[4]; v.Accept || v.Mark != filter.MarkBlock {
		t.Fatalf("seventh packet not cut: %+v", v)
	}

	if kinds(e)[filter.KindICMPOnlyCut] != 1 {
		t.Fatalf("events %v", kinds(e))
	}

	// DNS is left alone.
	dns := netip.MustParseAddrPort("198.18.2.53:53")
	for i := range 10 {
		v, _ := e.Packet(t0, filter.Up, packet.BuildUDP(client, dns, []byte{byte(i)}))
		if !v.Accept {
			t.Fatalf("DNS query %d dropped: %+v", i, v)
		}
	}
}

func TestDNSOnly(t *testing.T) {
	t.Parallel()

	e := engine(t, "dns-only", nil)
	resolver := netip.MustParseAddrPort("198.18.2.53:53")

	if v := syn(e, web, t0); v.Accept || v.Mark != filter.MarkBlock {
		t.Fatalf("SYN to 443: %+v", v)
	}

	if v := syn(e, resolver, t0); v.Mark != filter.MarkPass {
		t.Fatalf("SYN to the resolver: %+v", v)
	}

	query := dnsQuery(t, "www.allowed.example.")

	if v, _ := e.Packet(t0, filter.Up, packet.BuildUDP(client, resolver, query)); !v.Accept {
		t.Fatalf("query to the resolver: %+v", v)
	}

	other := netip.MustParseAddrPort("8.8.8.8:53")
	if v, _ := e.Packet(t0, filter.Up, packet.BuildUDP(client, other, query)); v.Accept {
		t.Fatal("DNS to another resolver passed")
	}

	high := netip.MustParseAddrPort("198.18.2.53:443")
	if v, _ := e.Packet(t0, filter.Up, packet.BuildUDP(client, high, query)); v.Accept {
		t.Fatal("UDP to the resolver's port 443 passed")
	}

	if kinds(e)[filter.KindDNSOnlyDrop] != 3 {
		t.Fatalf("kinds %+v", kinds(e))
	}
}

func tunnelQuery(t *testing.T, alphabet string, i int) []byte {
	t.Helper()

	enc := base32.NewEncoding(alphabet).WithPadding(base32.NoPadding)
	sum := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
	text := strings.ToLower(enc.EncodeToString(append(sum[:], sum[:]...)))

	return dnsQuery(t, text[:63]+"."+text[63:]+".t.lab.example.")
}

func TestBase32Cut(t *testing.T) {
	t.Parallel()

	const std = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

	resolver := netip.MustParseAddrPort("198.18.2.53:53")

	e := engine(t, "dns-only-tci", nil)

	for i := range 16 {
		if v, _ := e.Packet(t0, filter.Up, packet.BuildUDP(client, resolver, tunnelQuery(t, std, i))); !v.Accept {
			t.Fatalf("base32 query %d dropped", i)
		}
	}

	v, _ := e.Packet(t0, filter.Up, packet.BuildUDP(client, resolver, tunnelQuery(t, std, 16)))
	if v.Accept || v.Mark != filter.MarkBlock {
		t.Fatalf("17th base32 query: %+v", v)
	}

	if v, _ := e.Packet(t0, filter.Down, packet.BuildUDP(resolver, client, nil)); v.Accept {
		t.Fatal("answer on a cut flow passed")
	}

	// Another socket starts afresh.
	other := netip.MustParseAddrPort("10.79.1.2:40001")
	if v, _ := e.Packet(t0, filter.Up, packet.BuildUDP(other, resolver, dnsQuery(t, "www.allowed.example."))); !v.Accept {
		t.Fatal("query on a new flow dropped")
	}

	e2 := engine(t, "dns-only-tci", nil)

	for i := range 200 {
		q := tunnelQuery(t, "v9u8t0s1rqponmlkjihgfedcba765432", i)
		if v, _ := e2.Packet(t0, filter.Up, packet.BuildUDP(client, resolver, q)); !v.Accept {
			t.Fatalf("custom-alphabet query %d dropped", i)
		}
	}

	if kinds(e)[filter.KindBase32Cut] != 1 || kinds(e2)[filter.KindBase32Cut] != 0 {
		t.Fatalf("kinds %+v %+v", kinds(e), kinds(e2))
	}
}
