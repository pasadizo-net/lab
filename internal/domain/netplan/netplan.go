// Package netplan describes the lab's topology and renders the commands that
// build it: three network namespaces joined by veth pairs, the line's delay,
// loss and policer, and the nftables ruleset of the filter.
//
//	client (10.79.1.2) ── c0 ═ fc ── filter ── fs ═ s0 ── server (10.79.2.2)
//	                       policer            delay and loss
//	                       (access link)      (long haul, both directions)
//
// The filter sits next to the client, as an ISP's filter does, so a forged DNS
// answer reaches the client within milliseconds while a real answer crosses
// the long haul. The server namespace holds the "internet": the exits and the
// targets, on addresses of 198.18.0.0/15, the range RFC 2544 sets aside for
// benchmarks.
//
// The commands are data: the runner executes them and the report prints them,
// so an operator can read exactly what a run did.
package netplan

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/pasadizo-net/lab/internal/domain/filter"
	"github.com/pasadizo-net/lab/internal/domain/profile"
)

// Interface names.
const (
	ClientLink       = "c0"
	FilterClientLink = "fc"
	FilterServerLink = "fs"
	ServerLink       = "s0"
)

const (
	// netemLimit is the netem queue in packets: enough for the delay-bandwidth
	// product of 200 Mbit/s over 100 ms, about 1700 packets of 1500 bytes.
	netemLimit = 10000
	// maxExits is how many exit addresses the server namespace holds.
	maxExits = 8
	percent  = 100
	half     = 2
)

// Command is one command of the plan, run in a namespace ("" is the
// sandbox's own namespace).
type Command struct {
	NS    string   `json:"ns,omitzero"`
	Argv  []string `json:"argv"`
	Stdin string   `json:"-"`
}

// String writes the command as an operator would type it.
func (c Command) String() string {
	cmd := strings.Join(c.Argv, " ")
	if c.Stdin != "" {
		cmd += " <<EOF ... EOF"
	}

	if c.NS == "" {
		return cmd
	}

	return "ip netns exec " + c.NS + " " + cmd
}

// Plan is the topology of a run.
type Plan struct {
	Client string
	Filter string
	Server string

	ClientAddr       netip.Prefix
	FilterClientAddr netip.Prefix
	FilterServerAddr netip.Prefix
	ServerAddr       netip.Prefix

	// Internet is routed from the filter to the server namespace.
	Internet netip.Prefix
	// Exits are the addresses the Pasadizo exits listen on.
	Exits []netip.Addr
	// Targets.
	Web      netip.Addr
	Famous   netip.Addr
	Grey     netip.Addr
	Resolver netip.Addr
	// Sinkhole is the range of forged DNS answers; the filter drops traffic
	// to it.
	Sinkhole netip.Prefix
	// Queue is the NFQUEUE number of the filter program.
	Queue uint16
}

// Default returns the lab's topology. The prefix keeps the namespace names
// apart from anything else on a machine that runs the lab as root.
func Default() Plan {
	exits := make([]netip.Addr, 0, maxExits)
	for i := range maxExits {
		exits = append(exits, netip.AddrFrom4([4]byte{198, 18, 1, byte(i + 1)}))
	}

	return Plan{
		Client:           "pzlab-client",
		Filter:           "pzlab-filter",
		Server:           "pzlab-server",
		ClientAddr:       netip.MustParsePrefix("10.79.1.2/24"),
		FilterClientAddr: netip.MustParsePrefix("10.79.1.1/24"),
		FilterServerAddr: netip.MustParsePrefix("10.79.2.1/24"),
		ServerAddr:       netip.MustParsePrefix("10.79.2.2/24"),
		Internet:         netip.MustParsePrefix("198.18.0.0/15"),
		Exits:            exits,
		Web:              netip.MustParseAddr("198.18.2.1"),
		Famous:           netip.MustParseAddr("198.18.3.1"),
		Grey:             netip.MustParseAddr("198.19.0.1"),
		Resolver:         netip.MustParseAddr("198.18.2.53"),
		Sinkhole:         netip.MustParsePrefix("10.10.34.0/24"),
		Queue:            0,
	}
}

// Names is the lab's DNS: the names the targets answer to and the address
// each resolves to. The built-in profiles refer to these names.
func (p Plan) Names() map[string]netip.Addr {
	return map[string]netip.Addr{
		"www.allowed.example": p.Web,
		"blocked.example":     p.Web,
		"www.blocked.example": p.Web,
		"www.famous.example":  p.Famous,
		"grey.example":        p.Grey,
		"cdn-allowed.example": p.Grey,
	}
}

// ServerAddrs are the addresses the server namespace answers on besides its
// link address: the exits and the targets.
func (p Plan) ServerAddrs() []netip.Addr {
	return append([]netip.Addr{p.Web, p.Famous, p.Grey, p.Resolver}, p.Exits...)
}

// Namespaces lists the namespaces of the plan.
func (p Plan) Namespaces() []string {
	return []string{p.Client, p.Filter, p.Server}
}

func cmd(ns string, argv ...string) Command {
	return Command{NS: ns, Argv: argv, Stdin: ""}
}

// Setup returns the commands that build the topology for prof, in order.
func (p Plan) Setup(prof profile.Profile) []Command {
	out := make([]Command, 0, 64) //nolint:mnd // about fifty commands

	for _, ns := range p.Namespaces() {
		out = append(out, cmd("", "ip", "netns", "add", ns))
	}

	out = append(out,
		cmd("", "ip", "link", "add", ClientLink, "netns", p.Client, "type", "veth",
			"peer", "name", FilterClientLink, "netns", p.Filter),
		cmd("", "ip", "link", "add", FilterServerLink, "netns", p.Filter, "type", "veth",
			"peer", "name", ServerLink, "netns", p.Server),
	)

	out = append(out, p.links()...)
	out = append(out, p.Line(prof)...)
	out = append(out, Command{NS: p.Filter, Argv: []string{"nft", "-f", "-"}, Stdin: p.Ruleset(prof)})
	out = append(out, p.ICMPOnly(prof)...)

	return out
}

// ICMPOnly returns the rules of the icmp_only regime that the kernel applies:
// every IP protocol but TCP, UDP and ICMP is dropped, and ICMP towards the
// client is capped at the profile's packet rate, all types together. The
// filter program cuts TCP and UDP flows.
func (p Plan) ICMPOnly(prof profile.Profile) []Command {
	only := prof.ICMPOnly
	if !only.Enabled {
		return nil
	}

	out := []Command{
		cmd(p.Filter, "nft", "add", "rule", "inet", "pzlab", "forward",
			"meta", "l4proto", "!=", "{", "tcp,", "udp,", "icmp", "}", "counter", "drop"),
	}

	if only.DownPPS > 0 {
		// A tenth of a second of the rate may pass at once.
		burst := max(only.DownPPS/10, 1) //nolint:mnd // a tenth of a second
		out = append(out, cmd(p.Filter, "nft", "add", "rule", "inet", "pzlab", "forward",
			"iifname", FilterServerLink, "meta", "l4proto", "icmp",
			"limit", "rate", "over", strconv.Itoa(only.DownPPS)+"/second", "burst", strconv.Itoa(burst), "packets",
			"counter", "drop"))
	}

	return out
}

// Line returns the tc commands of the line: netem on both directions of the
// long haul and the policer on the access link.
func (p Plan) Line(prof profile.Profile) []Command {
	var out []Command

	l := prof.Line
	if l.RTT > 0 || l.Loss.Enabled() {
		for _, side := range []struct{ ns, dev string }{{p.Filter, FilterServerLink}, {p.Server, ServerLink}} {
			argv := []string{"tc", "qdisc", "add", "dev", side.dev, "root", "netem", "limit", strconv.Itoa(netemLimit)}
			argv = append(argv, "delay", millis(l.RTT.D()/half))

			if l.Jitter > 0 {
				argv = append(argv, millis(l.Jitter.D()))
			}

			if l.Loss.Enabled() {
				g := l.Loss
				argv = append(argv, "loss", "gemodel", pct(g.P), pct(g.R), pct(g.BadLoss), pct(g.GoodLoss))
			}

			out = append(out, cmd(side.ns, argv...))
		}
	}

	pol := l.Policer
	if pol.UpMbit > 0 || pol.DownMbit > 0 {
		out = append(out, cmd(p.Filter, "tc", "qdisc", "add", "dev", FilterClientLink, "clsact"))
	}

	burst := strconv.Itoa(pol.BurstKB) + "k"

	for _, dir := range []struct {
		hook string
		rate float64
	}{{"ingress", pol.UpMbit}, {"egress", pol.DownMbit}} {
		if dir.rate <= 0 {
			continue
		}

		out = append(out, cmd(p.Filter, "tc", "filter", "add", "dev", FilterClientLink, dir.hook,
			"matchall", "action", "police", "rate", mbit(dir.rate), "burst", burst, "drop"))
	}

	return out
}

func millis(d time.Duration) string {
	return strconv.FormatFloat(float64(d)/float64(time.Millisecond), 'f', -1, 64) + "ms"
}

func pct(v float64) string {
	return strconv.FormatFloat(v*percent, 'f', -1, 64) + "%"
}

func mbit(v float64) string {
	return strconv.FormatFloat(v, 'f', -1, 64) + "mbit"
}

// Ruleset is the filter's nftables ruleset. Undecided flows go to the queue;
// the program persists a decision by repeating the packet with an fwmark,
// which the ruleset copies into the conntrack mark (see filter.Mark).
//
// The leaked counter counts new flows from the client to any address but the
// tunnel's endpoints (the exits, and the resolver while a DNS tunnel runs):
// in a Pasadizo scenario such a flow left the tunnel ("direct"). Only new
// flows count, so the last packets of a connection an earlier scenario opened
// do not.
// The cut chain is where a scenario drops an exit to force a failover.
//
// The invalid counter counts the forwarded packets that connection tracking
// marks invalid; with the router's drop_invalid they are also dropped, and
// with masquerade the client's address is translated, as a home router does.
func (p Plan) Ruleset(prof profile.Profile) string {
	exits := make([]string, len(p.Exits))
	for i, e := range p.Exits {
		exits[i] = e.String()
	}

	invalid := "ct state invalid counter name invalid"
	if prof.Router.DropInvalid {
		invalid += " drop"
	}

	nat := ""
	if prof.Router.Masquerade {
		nat = fmt.Sprintf(`

	chain postrouting {
		type nat hook postrouting priority srcnat; policy accept;
		ip saddr %s oifname %q masquerade
	}`, p.ClientAddr.Addr(), FilterServerLink)
	}

	return fmt.Sprintf(`table inet pzlab {
	counter leaked {
	}

	set endpoints {
		type ipv4_addr
		elements = { %[2]s }
	}

	counter invalid {
	}

	chain cut {
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
		jump cut
		%[8]s
		ip saddr %[1]s ip daddr != @endpoints ct state new counter name leaked
		meta mark != 0 ct mark set meta mark
		ct mark %#[3]x drop
		meta mark != 0 accept
		ct mark %#[4]x accept
		ct mark %#[5]x iifname %[6]q accept
		meta l4proto { tcp, udp } queue num %[7]d bypass
	}%[9]s
}
`, p.ClientAddr.Addr(), strings.Join(exits, ", "),
		uint32(filter.MarkBlock), uint32(filter.MarkPass), uint32(filter.MarkCap),
		FilterServerLink, p.Queue, invalid, nat)
}

// Cut returns the command that drops everything to an exit address, to
// force a group to fail over.
func (p Plan) Cut(addr netip.Addr) Command {
	return cmd(p.Filter, "nft", "add", "rule", "inet", "pzlab", "cut", "ip", "daddr", addr.String(), "drop")
}

// Uncut returns the command that removes every cut.
func (p Plan) Uncut() Command {
	return cmd(p.Filter, "nft", "flush", "chain", "inet", "pzlab", "cut")
}

// AddEndpoint returns the command that makes addr a tunnel endpoint, so new
// flows to it do not count as leaked.
func (p Plan) AddEndpoint(addr netip.Addr) Command {
	return cmd(p.Filter, "nft", "add", "element", "inet", "pzlab", "endpoints", "{ "+addr.String()+" }")
}

// DeleteEndpoint returns the command that undoes AddEndpoint.
func (p Plan) DeleteEndpoint(addr netip.Addr) Command {
	return cmd(p.Filter, "nft", "delete", "element", "inet", "pzlab", "endpoints", "{ "+addr.String()+" }")
}

// ResetLeaked returns the command that zeroes the leaked counter.
func (p Plan) ResetLeaked() Command {
	return cmd(p.Filter, "nft", "reset", "counter", "inet", "pzlab", "leaked")
}

// ResetInvalid returns the command that zeroes the invalid counter.
func (p Plan) ResetInvalid() Command {
	return cmd(p.Filter, "nft", "reset", "counter", "inet", "pzlab", "invalid")
}

// ReadInvalid returns the command that prints the invalid counter as JSON.
func (p Plan) ReadInvalid() Command {
	return cmd(p.Filter, "nft", "-j", "list", "counter", "inet", "pzlab", "invalid")
}

// ReadLeaked returns the command that prints the leaked counter as JSON.
func (p Plan) ReadLeaked() Command {
	return cmd(p.Filter, "nft", "-j", "list", "counter", "inet", "pzlab", "leaked")
}

// Teardown returns the commands that remove the namespaces.
func (p Plan) Teardown() []Command {
	out := make([]Command, 0, len(p.Namespaces()))
	for _, ns := range p.Namespaces() {
		out = append(out, cmd("", "ip", "netns", "del", ns))
	}

	return out
}

func (p Plan) links() []Command {
	type link struct {
		ns, dev string
		addrs   []netip.Prefix
	}

	links := []link{
		{p.Client, ClientLink, []netip.Prefix{p.ClientAddr}},
		{p.Filter, FilterClientLink, []netip.Prefix{p.FilterClientAddr}},
		{p.Filter, FilterServerLink, []netip.Prefix{p.FilterServerAddr}},
		{p.Server, ServerLink, []netip.Prefix{p.ServerAddr}},
	}

	var out []Command

	for _, ns := range p.Namespaces() {
		out = append(out, cmd(ns, "ip", "link", "set", "lo", "up"))
	}

	for _, l := range links {
		for _, a := range l.addrs {
			out = append(out, cmd(l.ns, "ip", "addr", "add", a.String(), "dev", l.dev))
		}

		// Segmentation offloads would hand netem 64 KiB super-packets, so one
		// loss would drop dozens of segments at once.
		out = append(out,
			cmd(l.ns, "ethtool", "-K", l.dev, "tso", "off", "gso", "off", "gro", "off"),
			cmd(l.ns, "ip", "link", "set", l.dev, "up"),
		)
	}

	for _, a := range p.ServerAddrs() {
		out = append(out, cmd(p.Server, "ip", "addr", "add", a.String()+"/32", "dev", "lo"))
	}

	out = append(out,
		cmd(p.Client, "ip", "route", "add", "default", "via", p.FilterClientAddr.Addr().String()),
		cmd(p.Server, "ip", "route", "add", "default", "via", p.FilterServerAddr.Addr().String()),
		cmd(p.Filter, "ip", "route", "add", p.Internet.String(), "via", p.ServerAddr.Addr().String()),
		cmd(p.Filter, "ip", "route", "add", "blackhole", p.Sinkhole.String()),
		cmd(p.Filter, "sysctl", "-q", "-w", "net.ipv4.ip_forward=1"),
	)

	return out
}
