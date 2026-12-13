// Package filter is the decision logic of the emulated filter. It reads each
// queued packet, keeps per-flow state (TCP reassembly of the client's first
// bytes, QUIC CRYPTO reassembly, token buckets) and returns a verdict, plus any
// packets the filter forges: DNS answers, RST segments, the REALITY-style EOF.
//
// The engine has no I/O and no clock: the caller passes the time with every
// call, so the rules are tested with fixed times and recorded packets.
package filter

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/pasadizo-net/lab/internal/domain/dnsforge"
	"github.com/pasadizo-net/lab/internal/domain/entropy"
	"github.com/pasadizo-net/lab/internal/domain/names"
	"github.com/pasadizo-net/lab/internal/domain/packet"
	"github.com/pasadizo-net/lab/internal/domain/profile"
	"github.com/pasadizo-net/lab/internal/domain/quic"
	"github.com/pasadizo-net/lab/internal/domain/tlsinfo"
)

// Direction says which side a packet came from.
type Direction uint8

// The directions.
const (
	// Up is from the client towards the internet.
	Up Direction = iota + 1
	// Down is from the internet towards the client.
	Down
)

// Mark is the conntrack mark a verdict stores, so the kernel applies the
// decision to the rest of the flow without asking again.
type Mark uint32

// The marks. The nftables ruleset of the lab matches the same values.
const (
	// MarkNone leaves the flow undecided: its next packet is queued too.
	MarkNone Mark = 0
	// MarkPass lets the rest of the flow through in the kernel.
	MarkPass Mark = 1
	// MarkBlock drops the rest of the flow in the kernel.
	MarkBlock Mark = 2
	// MarkCap lets the download through in the kernel and keeps queueing
	// the upload, which the engine rate-limits.
	MarkCap Mark = 3
)

// Verdict is the decision on one packet.
type Verdict struct {
	Accept bool
	Mark   Mark
}

// Kind names what the filter did or saw, for the run's log.
type Kind string

// The event kinds.
const (
	KindTLS            Kind = "tls-hello"
	KindQUIC           Kind = "quic-hello"
	KindSNIBlock       Kind = "sni-block"
	KindGreyCut        Kind = "grey-cut"
	KindMismatchEOF    Kind = "mismatch-eof"
	KindDNSForge       Kind = "dns-forge"
	KindFullyEncrypted Kind = "fully-encrypted"
	KindUDPDrop        Kind = "udp-drop"
	KindUDPCap         Kind = "udp-cap"
	KindAllowlistDrop  Kind = "allowlist-drop"
	KindDNSOnlyDrop    Kind = "dns-only-drop"
	KindBase32Cut      Kind = "base32-cut"
	KindICMPOnlyCut    Kind = "icmp-only-cut"
)

const (
	// maxStream bounds the client bytes kept to find a TCP hello.
	maxStream = 16 << 10
	// maxDataPackets is how many client data packets may pass before an
	// undecided TCP flow is let through as not TLS.
	maxDataPackets = 12
	// maxQUICPackets is how many client datagrams may pass before an
	// undecided UDP flow is judged without a hello.
	maxQUICPackets = 4
	// idleTimeout drops a flow from the table after this much silence.
	idleTimeout = 2 * time.Minute
	// maxEvents bounds the log kept for the report.
	maxEvents = 500
	httpsPort = 443
	dnsPort   = 53
	bitsPerB  = 8
	kilo      = 1000
	// base32Window is the size of the base32 rule's window, in multiples of
	// its threshold.
	base32Window = 2
	// minBucket is the smallest token bucket of a capped flow, so one
	// full-size datagram always fits.
	minBucket = 16 << 10
)

// Event is one entry of the filter's log.
type Event struct {
	At     time.Time `json:"at"`
	Kind   Kind      `json:"kind"`
	Flow   string    `json:"flow"`
	SNI    string    `json:"sni,omitzero"`
	JA4    string    `json:"ja4,omitzero"`
	Detail string    `json:"detail,omitzero"`
}

// Stats counts what the engine did.
type Stats struct {
	Packets  uint64          `json:"packets"`
	Flows    uint64          `json:"flows"`
	Injected uint64          `json:"injected"`
	Kinds    map[Kind]uint64 `json:"kinds"`
}

// Config sets up an engine.
type Config struct {
	Profile profile.Profile
	// Random returns a number in [0, 1). It drives the probabilistic
	// fully-encrypted rule; tests pass a fixed function.
	Random func() float64
}

type flowKey struct {
	proto  uint8
	client netip.AddrPort
	server netip.AddrPort
}

func (k flowKey) String() string {
	proto := "tcp"
	if k.proto == packet.ProtoUDP {
		proto = "udp"
	}

	return fmt.Sprintf("%s %s > %s", proto, k.client, k.server)
}

type state uint8

const (
	stateUndecided state = iota
	stateGrey
	stateWatch
	stateCapped
	stateBlocked
	statePassed
)

type flow struct {
	key     flowKey
	start   time.Time
	last    time.Time
	packets int
	state   state

	// TCP: the client's initial sequence number, its segments by offset,
	// and the next sequence numbers of both sides.
	isn         uint32
	haveISN     bool
	segments    map[uint32][]byte
	dataPackets int
	cliNext     uint32
	srvNext     uint32
	eofAt       time.Time

	// DNS: whether each of the flow's last queries looked like base32,
	// oldest first, for the base32 rule.
	base32 []bool

	// UDP: the QUIC CRYPTO stream and the cap's bucket.
	crypto     quic.Assembler
	udpPackets int
	tokens     float64
	tokensAt   time.Time
	loggedCap  bool
	sni, ja4   string
}

type timed struct {
	at  time.Time
	raw []byte
}

// Engine applies a profile's filter rules to packets.
type Engine struct {
	cfg     Config
	flows   map[flowKey]*flow
	pending []timed
	stats   Stats
	events  []Event
}

// New returns an engine for cfg.
func New(cfg Config) *Engine {
	if cfg.Random == nil {
		cfg.Random = func() float64 { return 0 }
	}

	return &Engine{
		cfg:     cfg,
		flows:   map[flowKey]*flow{},
		pending: nil,
		stats:   Stats{Packets: 0, Flows: 0, Injected: 0, Kinds: map[Kind]uint64{}},
		events:  nil,
	}
}

// Stats returns a copy of the counters.
func (e *Engine) Stats() Stats {
	s := e.stats
	s.Kinds = make(map[Kind]uint64, len(e.stats.Kinds))

	maps.Copy(s.Kinds, e.stats.Kinds)

	return s
}

// Events returns the log, oldest first.
func (e *Engine) Events() []Event {
	return slices.Clone(e.events)
}

// Packet decides on one packet seen at now coming from dir. It returns the
// verdict and the packets to send at once.
func (e *Engine) Packet(now time.Time, dir Direction, raw []byte) (Verdict, [][]byte) {
	e.stats.Packets++

	p, err := packet.Parse(raw)
	if err != nil {
		return Verdict{Accept: true, Mark: MarkNone}, nil
	}

	key := flowKey{proto: p.Proto, client: p.Src, server: p.Dst}
	if dir == Down {
		key.client, key.server = p.Dst, p.Src
	}

	f, ok := e.flows[key]
	if !ok {
		if dir == Down {
			return Verdict{Accept: true, Mark: MarkNone}, nil
		}

		//nolint:exhaustruct_v5 // the counters and sequence numbers start at zero
		f = &flow{key: key, start: now, last: now, segments: map[uint32][]byte{}}
		e.flows[key] = f
		e.stats.Flows++
	}

	f.last = now
	f.packets++

	if f.state == stateBlocked {
		return Verdict{Accept: false, Mark: MarkBlock}, nil
	}

	if f.state == stateGrey && f.packets > e.cfg.Profile.SNI.GreyPackets {
		f.state = stateBlocked
		e.log(now, f, KindGreyCut, fmt.Sprintf("after %d packets", e.cfg.Profile.SNI.GreyPackets))

		return Verdict{Accept: false, Mark: MarkBlock}, nil
	}

	if only := e.cfg.Profile.ICMPOnly; only.Enabled && f.key.server.Port() != dnsPort {
		return e.icmpOnly(now, f, only.FlowPackets), nil
	}

	if p.Proto == packet.ProtoTCP {
		return e.tcp(now, dir, f, p)
	}

	return e.udp(now, dir, f, p)
}

// Tick sends what is due at now: delayed DNS answers and the EOFs of
// mismatched flows. It also forgets idle flows.
func (e *Engine) Tick(now time.Time) [][]byte {
	var out [][]byte

	keep := e.pending[:0]

	for _, t := range e.pending {
		if now.Before(t.at) {
			keep = append(keep, t)

			continue
		}

		out = append(out, t.raw)
	}

	e.pending = keep

	for k, f := range e.flows {
		if f.state == stateWatch && !now.Before(f.eofAt) {
			f.state = stateBlocked
			// The server's FIN for the client, and an RST for the server so
			// it lets go too.
			out = append(out,
				packet.BuildTCP(f.key.server, f.key.client, f.srvNext, f.cliNext, packet.FlagFIN|packet.FlagACK, nil),
				packet.BuildTCP(f.key.client, f.key.server, f.cliNext, 0, packet.FlagRST, nil),
			)
			elapsed := now.Sub(f.start).Round(time.Millisecond)
			e.log(now, f, KindMismatchEOF, fmt.Sprintf("EOF %s after the SYN", elapsed))
		}

		if now.Sub(f.last) > idleTimeout {
			delete(e.flows, k)
		}
	}

	e.stats.Injected += uint64(len(out))

	return out
}

// icmpOnly lets a TCP or UDP flow send limit packets, both directions
// counted, and cuts it after them. The flow stays in the queue until then,
// so that every packet is counted.
func (e *Engine) icmpOnly(now time.Time, f *flow, limit int) Verdict {
	if f.packets <= limit {
		return Verdict{Accept: true, Mark: MarkNone}
	}

	v, _ := e.block(now, f, KindICMPOnlyCut, fmt.Sprintf("after %d packets", limit))

	return v
}

func (e *Engine) inject(out [][]byte) [][]byte {
	e.stats.Injected += uint64(len(out))

	return out
}

func (e *Engine) log(now time.Time, f *flow, kind Kind, detail string) {
	e.stats.Kinds[kind]++

	if len(e.events) >= maxEvents {
		return
	}

	e.events = append(e.events, Event{
		At: now, Kind: kind, Flow: f.key.String(), SNI: f.sni, JA4: f.ja4, Detail: detail,
	})
}

func (e *Engine) tcp(now time.Time, dir Direction, f *flow, p packet.Packet) (Verdict, [][]byte) {
	accept := Verdict{Accept: true, Mark: MarkNone}

	f.track(dir, p)

	if dir == Down {
		return accept, nil
	}

	switch {
	case f.state == stateWatch || f.state == stateGrey:
		return accept, nil
	case p.Has(packet.FlagSYN) && !p.Has(packet.FlagACK):
		f.isn, f.haveISN = p.Seq, true
		f.start = now

		if e.cfg.Profile.Allowlist.Enabled && p.Dst.Port() != httpsPort {
			return e.block(now, f, KindAllowlistDrop, "port not 443")
		}

		if e.cfg.Profile.DNSOnly.Enabled {
			if !e.allowedResolver(p) {
				return e.block(now, f, KindDNSOnlyDrop, "not DNS to an allowed resolver")
			}

			return e.pass(f), nil
		}

		return accept, nil
	case len(p.Payload) == 0 || f.state != stateUndecided:
		return accept, nil
	default:
		return e.tcpData(now, f, p)
	}
}

// track advances the next sequence number of the side that sent p, which the
// forged FIN and RST segments need.
func (f *flow) track(dir Direction, p packet.Packet) {
	advance := uint32(len(p.Payload)) //nolint:gosec // a segment is below 64 KiB
	if p.Has(packet.FlagSYN) || p.Has(packet.FlagFIN) {
		advance++
	}

	next := p.Seq + advance

	side := &f.cliNext
	if dir == Down {
		side = &f.srvNext
	}

	if after(next, *side) || *side == 0 {
		*side = next
	}
}

// tcpData reads a data segment of an undecided flow: it adds the segment to
// the client's stream and decides once a hello, or something else, is known.
func (e *Engine) tcpData(now time.Time, f *flow, p packet.Packet) (Verdict, [][]byte) {
	if !f.haveISN {
		f.isn, f.haveISN = p.Seq-1, true
	}

	offset := p.Seq - f.isn - 1
	if offset < maxStream {
		f.segments[offset] = slices.Clone(p.Payload)
	}

	f.dataPackets++

	if offset == 0 && e.looksFullyEncrypted(p.Payload) {
		return e.block(now, f, KindFullyEncrypted, "first payload looks random")
	}

	stream := assemble(f.segments)

	hello, err := tlsinfo.FromStream(stream)
	if err == nil {
		f.sni, f.ja4 = hello.ServerName, hello.JA4
		e.log(now, f, KindTLS, "")

		return e.tlsDecision(now, f, p)
	}

	if (len(stream) == 0 || errors.Is(err, tlsinfo.ErrIncomplete)) && f.dataPackets < maxDataPackets {
		return Verdict{Accept: true, Mark: MarkNone}, nil
	}

	if e.cfg.Profile.Allowlist.Enabled {
		return e.block(now, f, KindAllowlistDrop, "not TLS")
	}

	return e.pass(f), nil
}

// looksFullyEncrypted applies the fully-encrypted rule to a first payload.
func (e *Engine) looksFullyEncrypted(payload []byte) bool {
	fe := e.cfg.Profile.FullyEncrypted

	return fe.Enabled && entropy.Exempt(payload) == entropy.NotExempt && e.cfg.Random() < fe.Probability
}

func (e *Engine) tlsDecision(now time.Time, f *flow, p packet.Packet) (Verdict, [][]byte) {
	prof := e.cfg.Profile
	name := f.sni

	if prof.Allowlist.Enabled {
		if p.Dst.Port() == httpsPort && names.Match(name, prof.Allowlist.Names) {
			return e.pass(f), nil
		}

		return e.block(now, f, KindAllowlistDrop, "name not allowed")
	}

	if names.Match(name, prof.SNI.Block) {
		return e.blockTCP(now, f, KindSNIBlock, "blocked name")
	}

	if prof.Mismatch.Enabled {
		for _, nr := range prof.Mismatch.Names {
			if names.Match(name, []string{nr.Name}) && !inRanges(f.key.server.Addr(), nr.Ranges) {
				f.state = stateWatch
				f.eofAt = f.start.Add(prof.Mismatch.EOFAfter.D())

				return Verdict{Accept: true, Mark: MarkNone}, nil
			}
		}
	}

	if e.grey(f) {
		return Verdict{Accept: true, Mark: MarkNone}, nil
	}

	return e.pass(f), nil
}

// grey moves a flow to the grey state when its server is on a grey range and
// its name is not allowed there.
func (e *Engine) grey(f *flow) bool {
	sni := e.cfg.Profile.SNI
	if !inRanges(f.key.server.Addr(), sni.GreyRanges) || names.Match(f.sni, sni.Allow) {
		return false
	}

	f.state = stateGrey

	return true
}

func (e *Engine) pass(f *flow) Verdict {
	f.state = statePassed
	f.segments = nil

	return Verdict{Accept: true, Mark: MarkPass}
}

func (e *Engine) block(now time.Time, f *flow, kind Kind, detail string) (Verdict, [][]byte) {
	f.state = stateBlocked
	f.segments = nil
	e.log(now, f, kind, detail)

	return Verdict{Accept: false, Mark: MarkBlock}, nil
}

// blockTCP blocks a TCP flow with the profile's action: drop, or reset both
// ends.
func (e *Engine) blockTCP(now time.Time, f *flow, kind Kind, detail string) (Verdict, [][]byte) {
	v, _ := e.block(now, f, kind, detail)
	if e.cfg.Profile.SNI.Action != profile.BlockReset {
		return v, nil
	}

	return v, e.inject([][]byte{
		packet.BuildTCP(f.key.server, f.key.client, f.srvNext, f.cliNext, packet.FlagRST|packet.FlagACK, nil),
		packet.BuildTCP(f.key.client, f.key.server, f.cliNext, 0, packet.FlagRST, nil),
	})
}

func (e *Engine) udp(now time.Time, dir Direction, f *flow, p packet.Packet) (Verdict, [][]byte) {
	accept := Verdict{Accept: true, Mark: MarkNone}
	prof := e.cfg.Profile

	if dir == Down {
		return accept, nil
	}

	if prof.DNSOnly.Enabled && !e.allowedResolver(p) {
		return e.block(now, f, KindDNSOnlyDrop, "not DNS to an allowed resolver")
	}

	if p.Dst.Port() == dnsPort {
		if e.base32Cut(now, f, p) {
			return Verdict{Accept: false, Mark: MarkBlock}, nil
		}

		return accept, e.dns(now, f, p)
	}

	if prof.Allowlist.Enabled {
		return e.block(now, f, KindAllowlistDrop, "UDP")
	}

	switch f.state {
	case stateCapped:
		return e.capped(now, f, len(p.Payload)), nil
	case stateUndecided:
	case stateGrey, stateWatch, stateBlocked, statePassed:
		return accept, nil
	}

	f.udpPackets++

	if hello, done := e.quicHello(f, p.Payload); done {
		return e.quicDecision(now, f, p, hello)
	} else if f.crypto.Started() && f.udpPackets < maxQUICPackets {
		return accept, nil
	}

	return e.udpMode(now, f, p)
}

// quicHello adds a datagram's CRYPTO frames to the flow and returns the hello
// once it is complete.
func (e *Engine) quicHello(f *flow, payload []byte) (tlsinfo.Hello, bool) {
	var none tlsinfo.Hello

	if !quic.IsLongHeader(payload) {
		return none, false
	}

	frames, err := quic.Frames(payload)
	if err != nil || !f.crypto.Add(frames) {
		return none, false
	}

	stream := f.crypto.Contiguous()

	n, ok := tlsinfo.MessageLength(stream)
	if !ok || len(stream) < n {
		return none, false
	}

	hello, err := tlsinfo.FromMessage(stream[:n])
	if err != nil {
		return none, false
	}

	return hello, true
}

func (e *Engine) quicDecision(now time.Time, f *flow, p packet.Packet, hello tlsinfo.Hello) (Verdict, [][]byte) {
	f.sni, f.ja4 = hello.ServerName, "q"+trimFirst(hello.JA4)
	e.log(now, f, KindQUIC, "")

	if names.Match(f.sni, e.cfg.Profile.SNI.Block) {
		return e.block(now, f, KindSNIBlock, "blocked name in QUIC Initial")
	}

	if e.grey(f) {
		return Verdict{Accept: true, Mark: MarkNone}, nil
	}

	return e.udpMode(now, f, p)
}

func (e *Engine) udpMode(now time.Time, f *flow, p packet.Packet) (Verdict, [][]byte) {
	u := e.cfg.Profile.UDP
	if u.Mode == profile.UDPPass || slices.Contains(u.AllowedPorts, p.Dst.Port()) {
		return e.pass(f), nil
	}

	if u.Mode == profile.UDPDrop {
		return e.block(now, f, KindUDPDrop, "UDP to an unknown port")
	}

	f.state = stateCapped
	f.tokens = e.bucketSize()
	f.tokensAt = now

	v := e.capped(now, f, len(p.Payload))
	if v.Accept {
		v.Mark = MarkCap
	}

	return v, nil
}

func (e *Engine) bucketSize() float64 {
	rate := float64(e.cfg.Profile.UDP.CapKbit) * kilo / bitsPerB

	return max(rate/10, minBucket) //nolint:mnd // a tenth of a second of the rate
}

// capped applies the token bucket of a capped flow to n bytes.
func (e *Engine) capped(now time.Time, f *flow, n int) Verdict {
	rate := float64(e.cfg.Profile.UDP.CapKbit) * kilo / bitsPerB
	f.tokens = min(e.bucketSize(), f.tokens+now.Sub(f.tokensAt).Seconds()*rate)
	f.tokensAt = now

	if !f.loggedCap {
		f.loggedCap = true
		e.log(now, f, KindUDPCap, fmt.Sprintf("upload capped at %d kbit/s", e.cfg.Profile.UDP.CapKbit))
	}

	if f.tokens < float64(n) {
		return Verdict{Accept: false, Mark: MarkNone}
	}

	f.tokens -= float64(n)

	return Verdict{Accept: true, Mark: MarkNone}
}

// allowedResolver reports whether p goes to port 53 of a resolver the
// dns_only rule allows.
func (e *Engine) allowedResolver(p packet.Packet) bool {
	return p.Dst.Port() == dnsPort && slices.Contains(e.cfg.Profile.DNSOnly.Resolvers, p.Dst.Addr())
}

// base32Cut applies the base32 rule to a DNS query and reports whether it cut
// the flow. Packets that are not queries are not counted.
func (e *Engine) base32Cut(now time.Time, f *flow, p packet.Packet) bool {
	n := e.cfg.Profile.DNS.Base32Cut.Queries
	if n <= 0 {
		return false
	}

	q, err := dnsforge.Parse(p.Payload)
	if err != nil {
		return false
	}

	f.base32 = append(f.base32, names.LooksBase32(q.Name))
	if len(f.base32) > base32Window*n {
		f.base32 = f.base32[1:]
	}

	hits := 0

	for _, hit := range f.base32 {
		if hit {
			hits++
		}
	}

	if hits <= n {
		return false
	}

	f.base32 = nil
	f.sni = names.Canonical(q.Name)
	detail := fmt.Sprintf("more than %d of the last %d queries look like base32", n, base32Window*n)
	_, _ = e.block(now, f, KindBase32Cut, detail)

	return true
}

// dns forges the answer to a query for a filtered name. The query itself goes
// on, so the real answer arrives later, as on the real line.
func (e *Engine) dns(now time.Time, f *flow, p packet.Packet) [][]byte {
	d := e.cfg.Profile.DNS
	if !d.Forge {
		return nil
	}

	q, err := dnsforge.Parse(p.Payload)
	if err != nil || !names.Match(q.Name, d.ForgedNames(e.cfg.Profile.SNI)) {
		return nil
	}

	sink := dnsforge.Sinkhole(d.Sinkhole, names.Canonical(q.Name))

	answer, err := dnsforge.Answer(p.Payload, sink)
	if err != nil {
		return nil
	}

	f.sni = names.Canonical(q.Name)
	e.log(now, f, KindDNSForge, "answered "+sink.String())

	raw := packet.BuildUDP(p.Dst, p.Src, answer)
	if d.Delay.D() <= 0 {
		return e.inject([][]byte{raw})
	}

	e.pending = append(e.pending, timed{at: now.Add(d.Delay.D()), raw: raw})

	return nil
}

// assemble returns the client's bytes from offset zero up to the first gap.
func assemble(segments map[uint32][]byte) []byte {
	var out []byte

	for {
		seg, ok := segments[uint32(len(out))] //nolint:gosec // bounded by maxStream
		if !ok {
			// A retransmission may start inside what is known: look for a
			// segment that covers the end of out.
			seg = covering(segments, uint32(len(out))) //nolint:gosec // bounded by maxStream
			if seg == nil {
				return out
			}
		}

		out = append(out, seg...)
		if len(out) > maxStream {
			return out
		}
	}
}

func covering(segments map[uint32][]byte, at uint32) []byte {
	for off, seg := range segments {
		if off < at && off+uint32(len(seg)) > at { //nolint:gosec // bounded by maxStream
			return seg[at-off:]
		}
	}

	return nil
}

func inRanges(a netip.Addr, ranges []netip.Prefix) bool {
	for _, r := range ranges {
		if r.Contains(a) {
			return true
		}
	}

	return false
}

// after reports whether sequence number a is after b, modulo 2^32.
func after(a, b uint32) bool {
	return int32(a-b) > 0 //nolint:gosec // serial-number arithmetic (RFC 1982)
}

func trimFirst(s string) string {
	if s == "" {
		return ""
	}

	return s[1:]
}
