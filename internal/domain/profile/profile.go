// Package profile holds the description of an emulated line and filter: the
// delay, loss and policer of the line, and the rules the filter applies.
// Profiles are TOML documents; one may extend another and change only what
// differs.
package profile

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// UDPMode says what the filter does with UDP to a port outside the allowed
// list.
type UDPMode string

// The UDP modes.
const (
	UDPPass UDPMode = "pass"
	UDPDrop UDPMode = "drop"
	UDPCap  UDPMode = "cap"
)

// BlockAction says how the filter ends a blocked TCP connection.
type BlockAction string

// The block actions.
const (
	// BlockDrop drops the hello and everything after it, so the client
	// times out, as Iran's filter does for most blocked names.
	BlockDrop BlockAction = "drop"
	// BlockReset answers with a TCP RST to both ends.
	BlockReset BlockAction = "reset"
)

const (
	maxExtends   = 8
	maxRate      = 100_000
	maxGreyCount = 1000
	// The defaults: a 256 KiB policer bucket, a 1.5 Mbit/s UDP cap, six
	// packets on a grey range (as reported), and the EOF and DNS delays
	// measured from Zi-tel.
	defaultBurstKB     = 256
	defaultCapKbit     = 1500
	defaultGreyPackets = 6
	defaultEOFAfter    = 170 * time.Millisecond
	defaultDNSDelay    = 2 * time.Millisecond
	defaultFlowPackets = 6
	defaultDownPPS     = 50_000
	maxPPS             = 10_000_000
	dnsPort            = 53
	// The lab's recursive resolver forwards this zone to the tunnel server
	// and gives up on a query after two seconds, as common resolvers do.
	defaultZone            = "t.lab.example"
	defaultResolverTimeout = 2 * time.Second
	maxBase32Queries       = 10000
)

// Errors returned by this package.
var (
	ErrInvalid     = errors.New("profile: invalid")
	ErrExtendsLoop = errors.New("profile: extends chain too long or circular")
)

// Duration is a time.Duration written as a Go duration string ("83ms").
type Duration time.Duration

// UnmarshalText reads a Go duration string.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return fmt.Errorf("%w: duration %q: %w", ErrInvalid, b, err)
	}

	*d = Duration(v)

	return nil
}

// MarshalText writes a Go duration string.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration {
	return time.Duration(d)
}

// Profile is one emulated line and filter.
type Profile struct {
	Name        string `json:"name"        toml:"name"`
	Description string `json:"description" toml:"description"`
	// Extends names the profile this one starts from.
	Extends        string         `json:"extends,omitzero" toml:"extends"`
	Line           Line           `json:"line"             toml:"line"`
	UDP            UDP            `json:"udp"              toml:"udp"`
	SNI            SNI            `json:"sni"              toml:"sni"`
	Mismatch       Mismatch       `json:"mismatch"         toml:"mismatch"`
	DNS            DNS            `json:"dns"              toml:"dns"`
	FullyEncrypted FullyEncrypted `json:"fully_encrypted"  toml:"fully_encrypted"`
	Allowlist      Allowlist      `json:"allowlist"        toml:"allowlist"`
	DNSOnly        DNSOnly        `json:"dns_only"         toml:"dns_only"`
	Resolver       Resolver       `json:"resolver"         toml:"resolver"`
	Router         Router         `json:"router"           toml:"router"`
	ICMPOnly       ICMPOnly       `json:"icmp_only"        toml:"icmp_only"`
}

// Line is the path between the client and the servers.
type Line struct {
	// RTT is the round-trip time the line adds; half of it is added in each
	// direction on the long-haul side of the filter.
	RTT Duration `json:"rtt" toml:"rtt"`
	// Jitter is the variation of the one-way delay.
	Jitter  Duration       `json:"jitter"  toml:"jitter"`
	Loss    GilbertElliott `json:"loss"    toml:"loss"`
	Policer Policer        `json:"policer" toml:"policer"`
}

// GilbertElliott is a two-state loss model: the line moves between a good and
// a bad state and loses packets with a different probability in each, so
// losses come in bursts, as on Zi-tel. Each direction gets its own model with
// these parameters. The values are probabilities per packet (0 to 1).
type GilbertElliott struct {
	// P is the probability of moving from the good to the bad state.
	P float64 `json:"p" toml:"p"`
	// R is the probability of moving from the bad to the good state.
	R float64 `json:"r" toml:"r"`
	// BadLoss is the loss probability in the bad state (1-h).
	BadLoss float64 `json:"bad_loss" toml:"bad_loss"`
	// GoodLoss is the loss probability in the good state (1-k).
	GoodLoss float64 `json:"good_loss" toml:"good_loss"`
}

// MeanLoss is the long-run share of lost packets.
func (g GilbertElliott) MeanLoss() float64 {
	if g.P+g.R == 0 {
		return g.GoodLoss
	}

	bad := g.P / (g.P + g.R)

	return bad*g.BadLoss + (1-bad)*g.GoodLoss
}

// MeanBurst is the mean number of packets the line stays in the bad state.
func (g GilbertElliott) MeanBurst() float64 {
	if g.R == 0 {
		return 0
	}

	return 1 / g.R
}

// Enabled reports whether the model loses any packet.
func (g GilbertElliott) Enabled() bool {
	return g.MeanLoss() > 0
}

// Policer is the contract's token-bucket policer on the access link.
type Policer struct {
	// UpMbit and DownMbit are the rates in Mbit/s; zero means none.
	UpMbit   float64 `json:"up_mbit"   toml:"up_mbit"`
	DownMbit float64 `json:"down_mbit" toml:"down_mbit"`
	// BurstKB is the bucket size in KiB.
	BurstKB int `json:"burst_kb" toml:"burst_kb"`
}

// UDP is the rule for UDP.
type UDP struct {
	Mode UDPMode `json:"mode" toml:"mode"`
	// CapKbit is the upload rate of each capped flow, in kbit/s.
	CapKbit int `json:"cap_kbit" toml:"cap_kbit"`
	// AllowedPorts are destination ports the rule leaves alone.
	AllowedPorts []uint16 `json:"allowed_ports" toml:"allowed_ports"`
}

// SNI is the rule on TLS server names, read from TCP hellos and from QUIC
// Initials.
type SNI struct {
	// Block lists names whose connections are cut.
	Block []string `json:"block" toml:"block"`
	// GreyRanges are address ranges where only names in Allow pass; any
	// other name is cut after GreyPackets packets, as on the Cloudflare
	// ranges.
	GreyRanges  []netip.Prefix `json:"grey_ranges"  toml:"grey_ranges"`
	Allow       []string       `json:"allow"        toml:"allow"`
	GreyPackets int            `json:"grey_packets" toml:"grey_packets"`
	Action      BlockAction    `json:"action"       toml:"action"`
}

// Mismatch is the REALITY-style rule: a connection whose server name belongs
// to known address ranges but goes to another address ends with an EOF a
// fixed time after its SYN.
type Mismatch struct {
	Enabled  bool        `json:"enabled"   toml:"enabled"`
	EOFAfter Duration    `json:"eof_after" toml:"eof_after"`
	Names    []NameRange `json:"names"     toml:"names"`
}

// NameRange ties a name to the address ranges it is served from.
type NameRange struct {
	Name   string         `json:"name"   toml:"name"`
	Ranges []netip.Prefix `json:"ranges" toml:"ranges"`
}

// DNS is the forging rule for plain DNS.
type DNS struct {
	Forge bool `json:"forge" toml:"forge"`
	// Names are forged; empty means the SNI block list.
	Names []string `json:"names" toml:"names"`
	// Sinkhole is the range the forged answers come from.
	Sinkhole netip.Prefix `json:"sinkhole" toml:"sinkhole"`
	// Delay is how long after the query the forged answer is sent.
	Delay Duration `json:"delay" toml:"delay"`
	// Base32Cut is the rule reported from TCI in November 2026: a UDP flow
	// of DNS queries whose names look like base32 is cut.
	Base32Cut Base32Cut `json:"base32_cut" toml:"base32_cut"`
}

// Base32Cut cuts a UDP flow of DNS queries once more than Queries of its last
// 2×Queries queries carry a name that looks like base32 (see
// names.LooksBase32): the flow's later packets are dropped in both
// directions. Zero turns the rule off.
type Base32Cut struct {
	Queries int `json:"queries" toml:"queries"`
}

// ForgedNames returns the names the filter forges.
func (d DNS) ForgedNames(s SNI) []string {
	if len(d.Names) > 0 {
		return d.Names
	}

	return s.Block
}

// FullyEncrypted is the 2023 heuristic of China's filter, off unless a
// profile turns it on.
type FullyEncrypted struct {
	Enabled bool `json:"enabled" toml:"enabled"`
	// Probability is the share of matching connections blocked; the paper
	// measured about a quarter, the lab defaults to all for clear results.
	Probability float64 `json:"probability" toml:"probability"`
}

// Allowlist is the shutdown rule: only DNS and TCP 443 with TLS to a listed
// name pass.
type Allowlist struct {
	Enabled bool     `json:"enabled" toml:"enabled"`
	Names   []string `json:"names"   toml:"names"`
}

// DNSOnly is the harshest shutdown: only DNS to the listed resolvers passes,
// on UDP and TCP port 53. Everything else, DNS to any other address
// included, is dropped.
type DNSOnly struct {
	Enabled   bool         `json:"enabled"   toml:"enabled"`
	Resolvers []netip.Addr `json:"resolvers" toml:"resolvers"`
}

// Resolver is the behaviour of the lab's recursive resolver for the zone it
// forwards to the DNS-tunnel server.
type Resolver struct {
	// Zone is forwarded to the tunnel server on the first exit, port 53.
	Zone string `json:"zone" toml:"zone"`
	// Shuffle reorders the A and AAAA records of an answer, as many
	// resolvers do.
	Shuffle bool `json:"shuffle" toml:"shuffle"`
	// Timeout is how long the resolver waits for the tunnel server before
	// it answers SERVFAIL.
	Timeout Duration `json:"timeout" toml:"timeout"`
}

// Router is the home router in front of the client, as the house's MikroTik:
// the filter namespace then also translates the client's address and keeps
// connection tracking strict.
type Router struct {
	// Masquerade rewrites the client's source address to the filter's, as a
	// home router's NAT does, so a flow that its connection tracking loses
	// stops working.
	Masquerade bool `json:"masquerade" toml:"masquerade"`
	// DropInvalid drops what connection tracking marks invalid, as the
	// default firewall of a home router does: among others a TCP segment
	// outside the window the tracker follows, or one of a flow it never saw
	// open.
	DropInvalid bool `json:"drop_invalid" toml:"drop_invalid"`
}

// ICMPOnly is the regime reported in October 2026 on some routes out of Iran
// (net4people/bbs#676): TCP and UDP flows are cut after a few packets, every
// other IP protocol is dropped, and only ICMP passes, under a packet-rate cap
// towards the client that all ICMP types share.
type ICMPOnly struct {
	Enabled bool `json:"enabled" toml:"enabled"`
	// FlowPackets is how many packets, both directions counted, a TCP or
	// UDP flow may send before it is cut. DNS is left alone.
	FlowPackets int `json:"flow_packets" toml:"flow_packets"`
	// DownPPS caps the ICMP packets towards the client, per second; zero
	// means none. The report measured the queue at about 45,000 and the cap
	// at 50,000 to 55,000.
	DownPPS int `json:"down_pps" toml:"down_pps"`
}

// Source finds the TOML text of a profile by name.
type Source func(name string) ([]byte, error)

// Load reads the profile called name from src, following its extends chain:
// the parent is decoded first and the child is decoded over it, so a child
// changes only the keys it writes (a list replaces the parent's list).
func Load(name string, src Source) (Profile, error) {
	var chain [][]byte

	seen := map[string]bool{}

	for next := name; next != ""; {
		if seen[next] || len(chain) >= maxExtends {
			return Profile{}, fmt.Errorf("%w: %s", ErrExtendsLoop, name)
		}

		seen[next] = true

		data, err := src(next)
		if err != nil {
			return Profile{}, fmt.Errorf("profile %s: %w", next, err)
		}

		var head struct {
			Extends string `toml:"extends"`
		}

		err = toml.Unmarshal(data, &head)
		if err != nil {
			return Profile{}, fmt.Errorf("%w: %s: %w", ErrInvalid, next, err)
		}

		chain = append(chain, data)
		next = head.Extends
	}

	p := Defaults()

	for _, data := range slices.Backward(chain) {
		dec := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields()
		err := dec.Decode(&p)
		if err != nil {
			return Profile{}, fmt.Errorf("%w: %s: %w", ErrInvalid, name, err)
		}
	}

	p.Name = name

	return p, p.Validate()
}

// Defaults is the profile every chain starts from: a clean line and a filter
// that passes everything.
func Defaults() Profile {
	return Profile{
		Name:        "",
		Description: "",
		Extends:     "",
		Line: Line{
			RTT:     0,
			Jitter:  0,
			Loss:    GilbertElliott{P: 0, R: 1, BadLoss: 0, GoodLoss: 0},
			Policer: Policer{UpMbit: 0, DownMbit: 0, BurstKB: defaultBurstKB},
		},
		UDP:      UDP{Mode: UDPPass, CapKbit: defaultCapKbit, AllowedPorts: []uint16{dnsPort}},
		SNI:      SNI{Block: nil, GreyRanges: nil, Allow: nil, GreyPackets: defaultGreyPackets, Action: BlockDrop},
		Mismatch: Mismatch{Enabled: false, EOFAfter: Duration(defaultEOFAfter), Names: nil},
		DNS: DNS{
			Forge:     false,
			Names:     nil,
			Sinkhole:  netip.MustParsePrefix("10.10.34.0/24"),
			Delay:     Duration(defaultDNSDelay),
			Base32Cut: Base32Cut{Queries: 0},
		},
		FullyEncrypted: FullyEncrypted{Enabled: false, Probability: 1},
		Allowlist:      Allowlist{Enabled: false, Names: nil},
		DNSOnly:        DNSOnly{Enabled: false, Resolvers: nil},
		Resolver:       Resolver{Zone: defaultZone, Shuffle: true, Timeout: Duration(defaultResolverTimeout)},
		Router:         Router{Masquerade: false, DropInvalid: false},
		ICMPOnly:       ICMPOnly{Enabled: false, FlowPackets: defaultFlowPackets, DownPPS: defaultDownPPS},
	}
}

// Validate checks that the values are in range.
func (p Profile) Validate() error {
	var errs []error

	check := func(ok bool, what string) {
		if !ok {
			errs = append(errs, fmt.Errorf("%w: %s: %s", ErrInvalid, p.Name, what))
		}
	}

	g := p.Line.Loss
	for _, v := range []float64{g.P, g.R, g.BadLoss, g.GoodLoss} {
		check(v >= 0 && v <= 1, fmt.Sprintf("loss probability %v outside 0..1", v))
	}

	pol := p.Line.Policer
	check(p.Line.RTT >= 0 && p.Line.Jitter >= 0, "negative delay")
	check(pol.UpMbit >= 0 && pol.UpMbit <= maxRate, fmt.Sprintf("policer up rate %v", pol.UpMbit))
	check(pol.DownMbit >= 0 && pol.DownMbit <= maxRate, fmt.Sprintf("policer down rate %v", pol.DownMbit))
	check(pol.BurstKB > 0, "policer burst must be positive")
	check(slices.Contains([]UDPMode{UDPPass, UDPDrop, UDPCap}, p.UDP.Mode), fmt.Sprintf("udp mode %q", p.UDP.Mode))
	check(p.UDP.Mode != UDPCap || p.UDP.CapKbit > 0, "udp cap needs cap_kbit")
	check(slices.Contains([]BlockAction{BlockDrop, BlockReset}, p.SNI.Action), fmt.Sprintf("sni action %q", p.SNI.Action))
	check(p.SNI.GreyPackets > 0 && p.SNI.GreyPackets < maxGreyCount, fmt.Sprintf("grey_packets %d", p.SNI.GreyPackets))
	check(p.DNS.Sinkhole.IsValid() && p.DNS.Sinkhole.Addr().Is4(), "dns sinkhole must be an IPv4 prefix")
	check(p.FullyEncrypted.Probability >= 0 && p.FullyEncrypted.Probability <= 1, "fully_encrypted probability")
	check(!p.Allowlist.Enabled || len(p.Allowlist.Names) > 0, "allowlist without names")
	check(p.ICMPOnly.FlowPackets > 0 && p.ICMPOnly.FlowPackets < maxGreyCount,
		fmt.Sprintf("icmp_only flow_packets %d", p.ICMPOnly.FlowPackets))
	check(p.ICMPOnly.DownPPS >= 0 && p.ICMPOnly.DownPPS <= maxPPS,
		fmt.Sprintf("icmp_only down_pps %d", p.ICMPOnly.DownPPS))

	return errors.Join(append(errs, p.validateDNS())...)
}

// validateDNS checks the rules of the DNS shutdown and of the resolver.
func (p Profile) validateDNS() error {
	var errs []error

	check := func(ok bool, what string) {
		if !ok {
			errs = append(errs, fmt.Errorf("%w: %s: %s", ErrInvalid, p.Name, what))
		}
	}

	check(!p.DNSOnly.Enabled || len(p.DNSOnly.Resolvers) > 0, "dns_only without resolvers")
	check(!p.DNSOnly.Enabled || !p.Allowlist.Enabled, "dns_only and allowlist together")
	check(p.DNS.Base32Cut.Queries >= 0 && p.DNS.Base32Cut.Queries <= maxBase32Queries,
		fmt.Sprintf("base32_cut queries %d", p.DNS.Base32Cut.Queries))
	check(p.Resolver.Zone != "" && p.Resolver.Timeout > 0, "resolver needs a zone and a timeout")

	return errors.Join(errs...)
}
