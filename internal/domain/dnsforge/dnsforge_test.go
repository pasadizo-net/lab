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
