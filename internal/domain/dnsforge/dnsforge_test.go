package dnsforge_test

import (
	"net/netip"
	"testing"

	"github.com/pasadizo-net/lab/internal/domain/dnsforge"
	"golang.org/x/net/dns/dnsmessage"
)

func query(t *testing.T, name string) []byte {
	t.Helper()

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 0x1234, RecursionDesired: true})
	err := b.StartQuestions()
	if err != nil {
		t.Fatal(err)
	}

	q := dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	err = b.Question(q)
	if err != nil {
		t.Fatal(err)
	}

	out, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}

	return out
}

func TestForgedAnswer(t *testing.T) {
	t.Parallel()

	q := query(t, "blocked.example.")

	parsed, err := dnsforge.Parse(q)
	if err != nil || parsed.Name != "blocked.example." || parsed.ID != 0x1234 {
		t.Fatalf("Parse: %+v %v", parsed, err)
	}

	sink := dnsforge.Sinkhole(netip.MustParsePrefix("10.10.34.0/24"), parsed.Name)
	if last := sink.As4()[3]; last < 34 || last > 36 {
		t.Fatalf("sinkhole %s outside .34-.36", sink)
	}

	if dnsforge.Sinkhole(netip.MustParsePrefix("10.10.34.0/24"), parsed.Name) != sink {
		t.Fatal("sinkhole not stable")
	}

	checkAnswer(t, q, sink)
}

// checkAnswer checks that the answer to q is one A record for sink.
func checkAnswer(t *testing.T, q []byte, sink netip.Addr) {
	t.Helper()

	resp, err := dnsforge.Answer(q, sink)
	if err != nil {
		t.Fatal(err)
	}

	var p dnsmessage.Parser

	h, err := p.Start(resp)
	if err != nil || !h.Response || h.ID != 0x1234 {
		t.Fatalf("header %+v %v", h, err)
	}

	err = p.SkipAllQuestions()
	if err != nil {
		t.Fatal(err)
	}

	rr, err := p.AllAnswers()
	if err != nil || len(rr) != 1 {
		t.Fatalf("answers %v %v", rr, err)
	}

	a, ok := rr[0].Body.(*dnsmessage.AResource)
	if !ok || netip.AddrFrom4(a.A) != sink {
		t.Fatalf("answer %v", rr[0].Body)
	}
}

func TestNXDomain(t *testing.T) {
	t.Parallel()

	resp, err := dnsforge.Answer(query(t, "unknown.example."), netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}

	var p dnsmessage.Parser

	h, err := p.Start(resp)
	if err != nil || h.RCode != dnsmessage.RCodeNameError {
		t.Fatalf("header %+v %v", h, err)
	}
}

func TestParseRejectsResponse(t *testing.T) {
	t.Parallel()

	resp, err := dnsforge.Answer(query(t, "a.example."), netip.MustParseAddr("1.2.3.4"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = dnsforge.Parse(resp)
	if err == nil {
		t.Fatal("a response was taken for a query")
	}
}

const binaryTXT = "\x00\\\xff\"bin"

func unpack(t *testing.T, b []byte) dnsmessage.Message {
	t.Helper()

	var msg dnsmessage.Message

	err := msg.Unpack(b)
	if err != nil {
		t.Fatal(err)
	}

	return msg
}

// tunnelAnswer is what a DNS-tunnel server sends back to query: n A records
// whose first byte numbers them, and a TXT record of binary data.
func tunnelAnswer(t *testing.T, query []byte, n int) []byte {
	t.Helper()

	msg := unpack(t, query)
	msg.Response, msg.Authoritative = true, true
	msg.Additionals = nil

	h := dnsmessage.ResourceHeader{
		Name: msg.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60, Length: 0,
	}
	for i := range n {
		a := &dnsmessage.AResource{A: [4]byte{byte(i), 1, 2, 3}}
		msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: h, Body: a})
	}

	h.Type = dnsmessage.TypeTXT
	txt := &dnsmessage.TXTResource{TXT: []string{binaryTXT}}
	msg.Answers = append(msg.Answers, dnsmessage.Resource{Header: h, Body: txt})

	out, err := msg.Pack()
	if err != nil {
		t.Fatal(err)
	}

	return out
}

func TestResolverUpstream(t *testing.T) {
	t.Parallel()

	up, c, err := dnsforge.Upstream(query(t, "AbCdEf0189.t.lab.example."), 0xbeef, 1232)
	if err != nil {
		t.Fatal(err)
	}

	if c.ID != 0x1234 || !c.RD || c.EDNS || c.Size != 512 {
		t.Fatalf("client %+v", c)
	}

	msg := unpack(t, up)
	if msg.ID != 0xbeef || msg.RecursionDesired || msg.Questions[0].Name.String() != "AbCdEf0189.t.lab.example." {
		t.Fatalf("upstream %+v", msg.Header)
	}

	if len(msg.Additionals) != 1 || msg.Additionals[0].Header.Class != 1232 {
		t.Fatalf("upstream EDNS %+v", msg.Additionals)
	}
}

func TestResolverDownstream(t *testing.T) {
	t.Parallel()

	up, c, err := dnsforge.Upstream(query(t, "x.t.lab.example."), 0xbeef, 1232)
	if err != nil {
		t.Fatal(err)
	}

	reverse := func(n int, swap func(i, j int)) {
		for i := range n / 2 {
			swap(i, n-1-i)
		}
	}

	down, err := dnsforge.Downstream(tunnelAnswer(t, up, 4), c, 1232, reverse)
	if err != nil {
		t.Fatal(err)
	}

	got := unpack(t, down)
	if got.ID != 0x1234 || !got.RecursionAvailable || got.Authoritative || len(got.Additionals) != 0 {
		t.Fatalf("downstream %+v", got.Header)
	}

	for i, want := range []byte{3, 2, 1, 0} {
		a, ok := got.Answers[i].Body.(*dnsmessage.AResource)
		if !ok || a.A[0] != want {
			t.Errorf("record %d is %v, want one starting with %d", i, got.Answers[i].Body, want)
		}
	}

	txt, ok := got.Answers[4].Body.(*dnsmessage.TXTResource)
	if !ok || txt.TXT[0] != binaryTXT {
		t.Errorf("TXT %v", got.Answers[4].Body)
	}
}

func TestResolverTruncates(t *testing.T) {
	t.Parallel()

	up, c, err := dnsforge.Upstream(query(t, "x.t.lab.example."), 1, 1232)
	if err != nil {
		t.Fatal(err)
	}

	down, err := dnsforge.Downstream(tunnelAnswer(t, up, 60), c, 1232, nil)
	if err != nil {
		t.Fatal(err)
	}

	got := unpack(t, down)
	if !got.Truncated || len(got.Answers) != 0 || len(down) > 512 {
		t.Fatalf("not truncated: %d bytes, %+v", len(down), got.Header)
	}
}

func TestServFail(t *testing.T) {
	t.Parallel()

	out, err := dnsforge.ServFail(query(t, "x.t.lab.example."))
	if err != nil {
		t.Fatal(err)
	}

	got := unpack(t, out)
	if got.RCode != dnsmessage.RCodeServerFailure || got.ID != 0x1234 {
		t.Fatalf("%+v", got.Header)
	}
}
