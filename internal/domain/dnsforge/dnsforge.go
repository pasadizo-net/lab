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
