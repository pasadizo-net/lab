// Package dnsforge reads plain DNS queries and writes the answers the lab
// needs: the forged sinkhole answers of the filter and the real answers of
// the lab's resolver.
package dnsforge

import (
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"

	"golang.org/x/net/dns/dnsmessage"
)

// sinkholeHosts are the last octets the filter answers with; Iran's filter
// answers with 10.10.34.34, .35 and .36.
const (
	sinkholeFirst = 34
	sinkholeCount = 3
	answerTTL     = 60
	maxMessage    = 512
)

// ErrNotQuery means the payload is not a DNS query with one question.
var ErrNotQuery = errors.New("dnsforge: not a DNS query")

// Query is the question of a DNS query.
type Query struct {
	ID   uint16
	Name string
	Type dnsmessage.Type
}

// Parse reads the first question of a DNS query.
func Parse(payload []byte) (Query, error) {
	var p dnsmessage.Parser

	h, err := p.Start(payload)
	if err != nil || h.Response {
		return Query{}, ErrNotQuery
	}

	q, err := p.Question()
	if err != nil {
		return Query{}, ErrNotQuery
	}

	return Query{ID: h.ID, Name: q.Name.String(), Type: q.Type}, nil
}

// Sinkhole picks the sinkhole address for a name inside prefix, the same one
// for a name every time.
func Sinkhole(prefix netip.Prefix, name string) netip.Addr {
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))

	a := prefix.Masked().Addr().As4()
	a[3] = byte(sinkholeFirst + h.Sum32()%sinkholeCount)

	return netip.AddrFrom4(a)
}

// Answer builds the response to query. With a valid addr it answers an A
// query with that address (other types get an empty answer, as the filter
// gives); with a zero addr it answers NXDOMAIN.
func Answer(query []byte, addr netip.Addr) ([]byte, error) {
	var p dnsmessage.Parser

	h, err := p.Start(query)
	if err != nil {
		return nil, ErrNotQuery
	}

	q, err := p.Question()
	if err != nil {
		return nil, ErrNotQuery
	}

	rcode := dnsmessage.RCodeSuccess
	if !addr.IsValid() {
		rcode = dnsmessage.RCodeNameError
	}

	b := dnsmessage.NewBuilder(make([]byte, 0, maxMessage), dnsmessage.Header{
		ID:                 h.ID,
		Response:           true,
		RecursionDesired:   h.RecursionDesired,
		RecursionAvailable: true,
		RCode:              rcode,
	})
	b.EnableCompression()

	err = errors.Join(b.StartQuestions(), b.Question(q))
	if err == nil && addr.IsValid() && addr.Is4() && q.Type == dnsmessage.TypeA {
		rh := dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: answerTTL}
		err = errors.Join(b.StartAnswers(), b.AResource(rh, dnsmessage.AResource{A: addr.As4()}))
	}

	if err != nil {
		return nil, fmt.Errorf("dnsforge: building the answer: %w", err)
	}

	out, err := b.Finish()
	if err != nil {
		return nil, fmt.Errorf("dnsforge: building the answer: %w", err)
	}

	return out, nil
}

// minUDPSize is the size every DNS client accepts (RFC 1035, RFC 6891).
const minUDPSize = 512

// Client is what a recursive resolver keeps of a client's query to answer
// it: its ID, its recursion bit and the largest answer it accepts.
type Client struct {
	ID   uint16
	RD   bool
	EDNS bool
	// Size is the client's EDNS(0) UDP size, capped at the resolver's own,
	// or 512 without EDNS(0).
	Size int
}

// Upstream rewrites a client's query as a recursive resolver sends it to an
// authoritative server: a new ID, no recursion bit, the question as the
// client wrote it (case included) and EDNS(0) with the resolver's own UDP
// size. It returns what the resolver needs to answer the client.
func Upstream(query []byte, id, udpSize uint16) ([]byte, Client, error) {
	var msg dnsmessage.Message

	err := msg.Unpack(query)
	if err != nil || msg.Response || len(msg.Questions) != 1 {
		return nil, Client{}, ErrNotQuery
	}

	c := Client{ID: msg.ID, RD: msg.RecursionDesired, EDNS: false, Size: minUDPSize}

	for _, rr := range msg.Additionals {
		if rr.Header.Type == dnsmessage.TypeOPT {
			c.EDNS = true
			c.Size = min(max(int(rr.Header.Class), minUDPSize), int(udpSize))
		}
	}

	msg.ID = id
	msg.RecursionDesired = false
	msg.Answers, msg.Authorities = nil, nil
	msg.Additionals = []dnsmessage.Resource{opt(udpSize)}

	out, err := msg.Pack()
	if err != nil {
		return nil, Client{}, fmt.Errorf("dnsforge: upstream query: %w", err)
	}

	return out, c, nil
}

// Downstream turns an authoritative answer into the resolver's answer to c:
// the client's ID and recursion bit, recursion available, not
// authoritative, the resolver's own EDNS(0) record if the client sent one,
// and the answer records in the order received, except that shuffle (if not
// nil) reorders the records of each A and AAAA set, as resolvers that rotate
// record sets do. An answer larger than the client accepts is truncated to
// its question with the TC bit, so the client would retry over TCP.
func Downstream(answer []byte, c Client, udpSize uint16, shuffle func(n int, swap func(i, j int))) ([]byte, error) {
	var msg dnsmessage.Message

	err := msg.Unpack(answer)
	if err != nil || !msg.Response {
		return nil, fmt.Errorf("dnsforge: authoritative answer: %w", ErrNotQuery)
	}

	msg.ID = c.ID
	msg.RecursionDesired = c.RD
	msg.RecursionAvailable = true
	msg.Authoritative = false
	msg.Additionals = nil

	if c.EDNS {
		msg.Additionals = []dnsmessage.Resource{opt(udpSize)}
	}

	if shuffle != nil {
		for _, t := range []dnsmessage.Type{dnsmessage.TypeA, dnsmessage.TypeAAAA} {
			shuffleType(msg.Answers, t, shuffle)
		}
	}

	out, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("dnsforge: answer: %w", err)
	}

	if len(out) <= c.Size {
		return out, nil
	}

	msg.Truncated = true
	msg.Answers, msg.Authorities = nil, nil

	out, err = msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("dnsforge: truncated answer: %w", err)
	}

	return out, nil
}

// ServFail answers query with SERVFAIL, as a resolver does when the
// authoritative server does not answer in time.
func ServFail(query []byte) ([]byte, error) {
	var msg dnsmessage.Message

	err := msg.Unpack(query)
	if err != nil || msg.Response {
		return nil, ErrNotQuery
	}

	msg.Response = true
	msg.RecursionAvailable = true
	msg.RCode = dnsmessage.RCodeServerFailure
	msg.Answers, msg.Authorities, msg.Additionals = nil, nil, nil

	out, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("dnsforge: SERVFAIL: %w", err)
	}

	return out, nil
}

func opt(udpSize uint16) dnsmessage.Resource {
	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{
			Name: dnsmessage.MustNewName("."), Type: dnsmessage.TypeOPT, Class: dnsmessage.Class(udpSize), TTL: 0, Length: 0,
		},
		Body: &dnsmessage.OPTResource{Options: nil},
	}
}

// shuffleType reorders the records of type t among their own positions.
func shuffleType(rrs []dnsmessage.Resource, t dnsmessage.Type, shuffle func(n int, swap func(i, j int))) {
	var idx []int

	for i, rr := range rrs {
		if rr.Header.Type == t {
			idx = append(idx, i)
		}
	}

	shuffle(len(idx), func(i, j int) {
		rrs[idx[i]], rrs[idx[j]] = rrs[idx[j]], rrs[idx[i]]
	})
}
