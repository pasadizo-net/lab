// Package scenario defines what a run measures: the scenarios (a direct
// baseline, one Pasadizo protocol, a group that must fail over, the house's
// own configuration), the checks the probe runs in each, and the outcome
// each check should have under a profile.
package scenario

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"text/template"

	"github.com/pasadizo-net/lab/internal/domain/names"
	"github.com/pasadizo-net/lab/internal/domain/netplan"
	"github.com/pasadizo-net/lab/internal/domain/profile"
)

// Kind says how a scenario reaches the targets.
type Kind string

// The kinds.
const (
	// Direct: the probe connects to the targets itself, as a client with no
	// tunnel does. The filter sees everything.
	Direct Kind = "direct"
	// Tunnel: the probe goes through a Pasadizo client in the client
	// namespace to a Pasadizo server in the server namespace.
	Tunnel Kind = "tunnel"
	// Group: like Tunnel, with a group of outbounds; the run cuts the first
	// exit and measures how long the group takes to fail over.
	Group Kind = "group"
	// House: the house's real client configuration, with its exits moved
	// into the lab. Like Group, the first exit is cut.
	House Kind = "house"
)

// ErrUnknown means a scenario name is not known.
var ErrUnknown = errors.New("scenario: unknown")

// Scenario is one way of reaching the targets.
type Scenario struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Kind        Kind   `json:"kind"`
	// Template names the directory of configs/scenarios that holds the
	// server.json and client.json templates; empty for Direct and House.
	Template string `json:"-"`
	// Server is the program that runs server.json: Pasadizo, or gost for
	// the scenarios that measure a gost service.
	Server Server `json:"server,omitzero"`
	// ViaResolver marks a DNS tunnel: the client reaches its exit only
	// through the lab's resolver, so the resolver counts as a tunnel
	// endpoint, and the checks move less data and wait longer (see Slow).
	ViaResolver bool `json:"via_resolver,omitzero"`
}

// Server is the program of a scenario's server side.
type Server string

// The servers.
const (
	ServerPasadizo Server = ""
	// ServerGost is gost v3 (github.com/go-gost/gost), run with -C on the
	// rendered server.json.
	ServerGost Server = "gost"
)

// Cuts reports whether the run cuts an exit during the scenario.
func (s Scenario) Cuts() bool {
	return s.Kind == Group || s.Kind == House
}

// Builtin returns the scenarios the lab ships.
func Builtin() []Scenario {
	return []Scenario{
		{Name: string(Direct), Kind: Direct, Template: "", Server: ServerPasadizo, ViaResolver: false,
			Description: "No tunnel: the probe reaches the targets itself, so the filter sees every connection."},
		{Name: "hy2-gecko", Kind: Tunnel, Template: "hy2-gecko", Server: ServerPasadizo, ViaResolver: false,
			Description: "Hysteria 2 with Gecko obfuscation, as the house's hy2 exits."},
		{Name: "hy2-salamander", Kind: Tunnel, Template: "hy2-salamander", Server: ServerPasadizo, ViaResolver: false,
			Description: "Hysteria 2 with Salamander obfuscation."},
		{Name: "hy2", Kind: Tunnel, Template: "hy2", Server: ServerPasadizo, ViaResolver: false,
			Description: "Hysteria 2 without obfuscation: its QUIC Initial, and so its server name, is readable."},
		{Name: "hy2-faketcp", Kind: Tunnel, Template: "hy2-faketcp", Server: ServerPasadizo, ViaResolver: false,
			Description: "Hysteria 2 with Gecko over fake TCP: each datagram is one segment of a kernel-opened TCP connection."},
		{Name: "anytls-ech", Kind: Tunnel, Template: "anytls-ech", Server: ServerPasadizo, ViaResolver: false,
			Description: "AnyTLS with a Chrome uTLS hello and ECH, as the house's anytls exits."},
		{Name: "icmp-tunnel", Kind: Tunnel, Template: "icmp-tunnel", Server: ServerPasadizo, ViaResolver: false,
			Description: "The icmp-tunnel carrier over ICMP echo, with FEC on lossy lines."},
		{Name: "icmp-tunnel-nofec", Kind: Tunnel, Template: "icmp-tunnel-nofec", Server: ServerPasadizo, ViaResolver: false,
			Description: "The icmp-tunnel carrier with FEC off: retransmission only."},
		{Name: "gost-icmp", Kind: Tunnel, Template: "gost-icmp", Server: ServerGost, ViaResolver: false,
			Description: "The gost outbound with the icmp transport (QUIC over ICMP echo) to a gost v3 service (--gost)."},
		{Name: "group-failover", Kind: Group, Template: "group-failover", Server: ServerPasadizo, ViaResolver: false,
			Description: "A fallback group of hy2-gecko on exit 1 and anytls-ech on exit 2; exit 1 is cut mid-run."},
		{Name: "house", Kind: House, Template: "", Server: ServerPasadizo, ViaResolver: false,
			Description: "The house's client configuration (--house) with its exits moved into the lab; exit 1 is cut mid-run."},
		{Name: "dnstunnel", Kind: Tunnel, Template: "dnstunnel", Server: ServerPasadizo, ViaResolver: true,
			Description: "A DNS tunnel through the lab's resolver to exit 1, with dnstt's base32 names and TXT answers."},
		{Name: "dnstunnel-alphabet", Kind: Tunnel, Template: "dnstunnel-alphabet", Server: ServerPasadizo, ViaResolver: true,
			Description: "The DNS tunnel with an alphabet that holds 0, 1, 8 and 9, so its names do not look like base32."},
	}
}

// Find returns the built-in scenario called name.
func Find(name string) (Scenario, error) {
	for _, s := range Builtin() {
		if s.Name == name {
			return s, nil
		}
	}

	return Scenario{}, fmt.Errorf("%w: %s", ErrUnknown, name)
}

// Probe kinds.
const (
	ProbeEcho     = "echo"
	ProbeHTTPS    = "https"
	ProbeDownload = "download"
	ProbeUpload   = "upload"
	ProbeTLSHold  = "tls-hold"
	ProbeDNS      = "dns"
)

// Check is one measurement of the probe.
type Check struct {
	Name string `json:"name"`
	// Probe is one of the Probe constants.
	Probe string `json:"probe"`
	// Target is the address the probe connects to.
	Target netip.AddrPort `json:"target"`
	// ServerName is the TLS server name, or the DNS name to query.
	ServerName string `json:"server_name,omitzero"`
	// Bytes is the size of a download or upload.
	Bytes int64 `json:"bytes,omitzero"`
	// Filter marks the checks that test the filter rather than the speed.
	Filter bool `json:"filter,omitzero"`
}

const (
	httpsPort = 443
	echoPort  = 7
	dnsPort   = 53
	// DownloadBytes is the size of the download check. With UploadBytes it
	// keeps a run short and light; the probe also stops after a fixed time.
	DownloadBytes = 16 << 20
	// UploadBytes is the size of the upload check.
	UploadBytes = 8 << 20
	// SlowDownloadBytes is the size of the download check through a DNS
	// tunnel, which carries tens of KB/s: the probe still stops after a
	// fixed time, but data it already handed to the tunnel would take
	// minutes to cross.
	SlowDownloadBytes = 512 << 10
	// SlowUploadBytes is the size of the upload check through a DNS tunnel.
	SlowUploadBytes = 64 << 10
	// Names of the lab's targets that the checks use.
	allowedName = "www.allowed.example"
	blockedName = "blocked.example"
	greyName    = "grey.example"
	greyAllowed = "cdn-allowed.example"
	famousName  = "www.famous.example"
)

// Checks returns the checks of a scenario. The DNS check only makes sense
// without a tunnel, since the probe does not send DNS through one.
func Checks(plan netplan.Plan, kind Kind) []Check {
	web := netip.AddrPortFrom(plan.Web, httpsPort)
	grey := netip.AddrPortFrom(plan.Grey, httpsPort)

	checks := []Check{
		{Name: "echo", Probe: ProbeEcho, Target: netip.AddrPortFrom(plan.Web, echoPort), ServerName: "", Bytes: 0,
			Filter: false},
		{Name: "https", Probe: ProbeHTTPS, Target: web, ServerName: allowedName, Bytes: 0, Filter: false},
		{Name: "download", Probe: ProbeDownload, Target: web, ServerName: allowedName, Bytes: DownloadBytes, Filter: false},
		{Name: "upload", Probe: ProbeUpload, Target: web, ServerName: allowedName, Bytes: UploadBytes, Filter: false},
		{Name: "sni-blocked", Probe: ProbeHTTPS, Target: web, ServerName: blockedName, Bytes: 0, Filter: true},
		{Name: "sni-grey", Probe: ProbeHTTPS, Target: grey, ServerName: greyName, Bytes: 0, Filter: true},
		{Name: "sni-grey-allowed", Probe: ProbeHTTPS, Target: grey, ServerName: greyAllowed, Bytes: 0, Filter: true},
		{Name: "sni-mismatch", Probe: ProbeTLSHold, Target: web, ServerName: famousName, Bytes: 0, Filter: true},
	}

	if kind == Direct {
		checks = append(checks, Check{
			Name: "dns-forged", Probe: ProbeDNS, Target: netip.AddrPortFrom(plan.Resolver, dnsPort),
			ServerName: blockedName, Bytes: 0, Filter: true,
		})
	}

	return checks
}

// Slow returns checks for a DNS tunnel: the same checks with the transfer
// sizes cut to SlowDownloadBytes and SlowUploadBytes.
func Slow(checks []Check) []Check {
	out := slices.Clone(checks)

	for i := range out {
		switch out[i].Probe {
		case ProbeDownload:
			out[i].Bytes = SlowDownloadBytes
		case ProbeUpload:
			out[i].Bytes = SlowUploadBytes
		}
	}

	return out
}

// Outcome is how a check ended.
type Outcome string

// The outcomes.
const (
	OK      Outcome = "ok"
	Timeout Outcome = "timeout"
	Reset   Outcome = "reset"
	EOF     Outcome = "eof"
	Forged  Outcome = "forged"
	Failed  Outcome = "error"
)

// Expect returns the outcome a check should have in a scenario of kind
// under prof. Through a tunnel the filter sees only the tunnel, so every
// check should pass; without one, the filter's rules decide.
func Expect(prof profile.Profile, kind Kind, c Check) Outcome {
	if kind != Direct {
		return OK
	}

	blocked := Timeout
	if prof.SNI.Action == profile.BlockReset {
		blocked = Reset
	}

	if prof.Allowlist.Enabled {
		return expectAllowlist(prof, c)
	}

	if prof.DNSOnly.Enabled {
		return expectDNSOnly(prof, c)
	}

	if prof.ICMPOnly.Enabled {
		return expectICMPOnly(prof, c)
	}

	return expectFiltered(prof, c, blocked)
}

// expectFiltered is the outcome without an allowlist.
func expectFiltered(prof profile.Profile, c Check, blocked Outcome) Outcome {
	switch c.Probe {
	case ProbeDNS:
		if prof.DNS.Forge && names.Match(c.ServerName, prof.DNS.ForgedNames(prof.SNI)) {
			return Forged
		}
	case ProbeEcho:
		if prof.FullyEncrypted.Enabled && prof.FullyEncrypted.Probability >= 1 {
			return Timeout
		}
	case ProbeTLSHold:
		if mismatched(prof, c) {
			return EOF
		}
	default:
		if names.Match(c.ServerName, prof.SNI.Block) {
			return blocked
		}

		if inRanges(c.Target.Addr(), prof.SNI.GreyRanges) && !names.Match(c.ServerName, prof.SNI.Allow) {
			return Timeout
		}
	}

	return OK
}

func expectAllowlist(prof profile.Profile, c Check) Outcome {
	switch c.Probe {
	case ProbeDNS:
		if prof.DNS.Forge && names.Match(c.ServerName, prof.DNS.ForgedNames(prof.SNI)) {
			return Forged
		}

		return OK
	case ProbeEcho:
		return Timeout
	default:
		if c.Target.Port() == httpsPort && names.Match(c.ServerName, prof.Allowlist.Names) {
			return OK
		}

		return Timeout
	}
}

// expectDNSOnly is the outcome when only DNS to the allowed resolvers passes.
func expectDNSOnly(prof profile.Profile, c Check) Outcome {
	if c.Probe != ProbeDNS || c.Target.Port() != dnsPort || !slices.Contains(prof.DNSOnly.Resolvers, c.Target.Addr()) {
		return Timeout
	}

	if prof.DNS.Forge && names.Match(c.ServerName, prof.DNS.ForgedNames(prof.SNI)) {
		return Forged
	}

	return OK
}

// echoPackets is how many packets the echo check's connection needs, both
// directions counted: the handshake, the data and its echo.
const echoPackets = 5

// expectICMPOnly is the outcome when only ICMP passes: DNS is left alone, the
// echo check fits in the packets a flow may send, and everything else is
// cut in its TLS handshake.
func expectICMPOnly(prof profile.Profile, c Check) Outcome {
	switch c.Probe {
	case ProbeDNS:
		if prof.DNS.Forge && names.Match(c.ServerName, prof.DNS.ForgedNames(prof.SNI)) {
			return Forged
		}

		return OK
	case ProbeEcho:
		if prof.ICMPOnly.FlowPackets >= echoPackets {
			return OK
		}

		return Timeout
	default:
		return Timeout
	}
}

func mismatched(prof profile.Profile, c Check) bool {
	if !prof.Mismatch.Enabled {
		return false
	}

	for _, nr := range prof.Mismatch.Names {
		if names.Match(c.ServerName, []string{nr.Name}) && !inRanges(c.Target.Addr(), nr.Ranges) {
			return true
		}
	}

	return false
}

func inRanges(a netip.Addr, ranges []netip.Prefix) bool {
	for _, r := range ranges {
		if r.Contains(a) {
			return true
		}
	}

	return false
}

// Assets are the values a scenario's templates refer to, generated for each
// run: the passwords are random and the certificates are made at run time.
type Assets struct {
	// Exits are the lab's exit addresses; templates use index .Exits 0.
	Exits         []netip.Addr
	Port          int
	Password      string
	ObfsPassword  string
	ServerName    string
	CertPath      string
	KeyPath       string
	CAPath        string
	ECHConfigPath string
	ECHKeyPath    string
	MixedPort     int
	TestURL       string
	// Resolver is the lab's resolver, the DNS tunnel's only way out, and
	// Zone the name it forwards to the tunnel server on exit 1.
	Resolver netip.Addr
	Zone     string
	// DNSPrivateKey and DNSPublicKey are the tunnel server's Noise key
	// pair on Curve25519, in hex.
	DNSPrivateKey string
	DNSPublicKey  string
}

// Render fills a template with assets and checks that the result is JSON.
func Render(name string, tmpl []byte, a Assets) ([]byte, error) {
	t, err := template.New(name).Option("missingkey=error").Parse(string(tmpl))
	if err != nil {
		return nil, fmt.Errorf("scenario template %s: %w", name, err)
	}

	var buf bytes.Buffer

	err = t.Execute(&buf, a)
	if err != nil {
		return nil, fmt.Errorf("scenario template %s: %w", name, err)
	}

	if !json.Valid(buf.Bytes()) {
		return nil, fmt.Errorf("%w: template %s does not render to JSON", ErrUnknown, name)
	}

	return buf.Bytes(), nil
}
