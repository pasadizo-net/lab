// Package report holds the result of a run, writes it as Markdown for a
// person, and compares two runs.
package report

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pasadizo-net/lab/internal/domain/filter"
	"github.com/pasadizo-net/lab/internal/domain/profile"
	"github.com/pasadizo-net/lab/internal/domain/scenario"
)

// SchemaVersion changes when the JSON of a run changes incompatibly.
const SchemaVersion = 1

// Check is the result of one check.
type Check struct {
	Name    string           `json:"name"`
	Probe   string           `json:"probe"`
	Target  string           `json:"target"`
	Filter  bool             `json:"filter,omitzero"`
	Expect  scenario.Outcome `json:"expect"`
	Outcome scenario.Outcome `json:"outcome"`
	// OK is true when the outcome is the expected one.
	OK         bool    `json:"ok"`
	DurationMS float64 `json:"duration_ms"`
	// ConnectMS is the time to the first byte of the tunnel or the TCP
	// connection; TTFBMS is the time to the first byte of the answer.
	ConnectMS float64 `json:"connect_ms,omitzero"`
	TTFBMS    float64 `json:"ttfb_ms,omitzero"`
	Bytes     int64   `json:"bytes,omitzero"`
	Mbps      float64 `json:"mbps,omitzero"`
	// Stalls counts gaps of more than StallGap in a transfer; StallMS is
	// their total.
	Stalls  int     `json:"stalls,omitzero"`
	StallMS float64 `json:"stall_ms,omitzero"`
	Error   string  `json:"error,omitzero"`
}

// StallGap is the gap in a transfer that counts as a stall.
const StallGap = 500 * time.Millisecond

const (
	msPerSecond = 1000
	percent     = 100
)

// Sample is one request of a failover watch.
type Sample struct {
	AtMS float64 `json:"at_ms"`
	OK   bool    `json:"ok"`
	MS   float64 `json:"ms"`
}

// Failover is what happened when an exit was cut.
type Failover struct {
	// Exit is the lab address that was cut.
	Exit string `json:"exit"`
	// CutAtMS is when the cut came, from the start of the watch.
	CutAtMS float64 `json:"cut_at_ms"`
	// Recovered tells whether a request succeeded after the cut, and
	// RecoveryMS how long after the cut the first such request started.
	Recovered  bool     `json:"recovered"`
	RecoveryMS float64  `json:"recovery_ms,omitzero"`
	Requests   int      `json:"requests"`
	Failed     int      `json:"failed"`
	Samples    []Sample `json:"samples"`
}

// Scenario is the result of one scenario.
type Scenario struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Kind        scenario.Kind `json:"kind"`
	Checks      []Check       `json:"checks"`
	Failover    *Failover     `json:"failover,omitzero"`
	// Leaked counts new flows from the client to any address but the exits
	// during a tunnel scenario: traffic that left the tunnel. Nil for the
	// direct baseline.
	Leaked *uint64 `json:"leaked,omitzero"`
	// Invalid counts the packets of the scenario that the filter's
	// connection tracking marked invalid, which a profile with the router's
	// drop_invalid also dropped. Nil for the direct baseline.
	Invalid *uint64 `json:"invalid,omitzero"`
	// House describes the rewrite of the house mode.
	House *scenario.HousePlan `json:"house,omitzero"`
	Error string              `json:"error,omitzero"`
}

// FilterSummary is what the filter program saw.
type FilterSummary struct {
	Stats  filter.Stats   `json:"stats"`
	Events []filter.Event `json:"events"`
}

// Run is the result of one run: one profile and its scenarios.
type Run struct {
	Schema    int             `json:"schema"`
	Tool      string          `json:"tool"`
	Version   string          `json:"version"`
	Started   time.Time       `json:"started"`
	DurationS float64         `json:"duration_s"`
	Sandbox   string          `json:"sandbox"`
	Pasadizo  string          `json:"pasadizo,omitzero"`
	Profile   profile.Profile `json:"profile"`
	Scenarios []Scenario      `json:"scenarios"`
	Filter    FilterSummary   `json:"filter"`
	Commands  []string        `json:"commands"`
}

// Find returns the check called name, if the scenario has it.
func (s Scenario) Find(name string) (Check, bool) {
	i := slices.IndexFunc(s.Checks, func(c Check) bool { return c.Name == name })
	if i < 0 {
		var none Check

		return none, false
	}

	return s.Checks[i], true
}

// Passed counts the checks whose outcome is the expected one.
func (s Scenario) Passed() (int, int) {
	n := 0

	for _, c := range s.Checks {
		if c.OK {
			n++
		}
	}

	return n, len(s.Checks)
}

// Find returns the scenario called name, if the run has it.
func (r Run) Find(name string) (Scenario, bool) {
	i := slices.IndexFunc(r.Scenarios, func(s Scenario) bool { return s.Name == name })
	if i < 0 {
		var none Scenario

		return none, false
	}

	return r.Scenarios[i], true
}

func ms(v float64) string {
	if v == 0 {
		return "–"
	}

	return fmt.Sprintf("%.0f ms", v)
}

func mbps(v float64) string {
	if v == 0 {
		return "–"
	}

	return fmt.Sprintf("%.1f", v)
}

func cell(c Check, ok bool, value string) string {
	if !ok {
		return "–"
	}

	if c.Outcome != scenario.OK {
		return string(c.Outcome)
	}

	return value
}

// Markdown writes the run for a person.
func Markdown(r Run) string {
	var b strings.Builder

	p := r.Profile
	fmt.Fprintf(&b, "# Pasadizo Lab run: %s\n\n", p.Name)
	fmt.Fprintf(&b, "%s\n\n", p.Description)
	fmt.Fprintf(&b, "Started %s, took %.0f s, sandbox: %s, %s %s.",
		r.Started.Format(time.RFC3339), r.DurationS, r.Sandbox, r.Tool, r.Version)

	if r.Pasadizo != "" {
		fmt.Fprintf(&b, " Pasadizo: %s.", r.Pasadizo)
	}

	b.WriteString("\n\n## Line and filter\n\n")
	writeProfile(&b, p)

	b.WriteString("\n## Summary\n\n")
	b.WriteString("| Scenario | Connect | HTTPS TTFB | Download Mbit/s | Upload Mbit/s | Stalls |" +
		" Checks as expected | Left the tunnel | Failover |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")

	for _, s := range r.Scenarios {
		writeSummaryRow(&b, s)
	}

	for _, s := range r.Scenarios {
		writeScenario(&b, s)
	}

	writeFilter(&b, r.Filter)

	b.WriteString("\n## Commands\n\n<details><summary>The commands that built the topology</summary>\n\n```sh\n")

	for _, c := range r.Commands {
		b.WriteString(c + "\n")
	}

	b.WriteString("```\n\n</details>\n")

	return b.String()
}

func writeProfile(b *strings.Builder, p profile.Profile) {
	l := p.Line
	fmt.Fprintf(b, "- Line: RTT %s, loss %.1f %% on average in bursts of %.1f packets (Gilbert-Elliott), "+
		"policer %s up and %s down.\n",
		l.RTT.D(), l.Loss.MeanLoss()*percent, l.Loss.MeanBurst(), rate(l.Policer.UpMbit), rate(l.Policer.DownMbit))

	var rules []string

	if len(p.SNI.Block) > 0 {
		rules = append(rules, "server names blocked: "+strings.Join(p.SNI.Block, ", "))
	}

	if len(p.SNI.GreyRanges) > 0 {
		rules = append(rules, fmt.Sprintf("grey ranges cut after %d packets unless the name is %s",
			p.SNI.GreyPackets, strings.Join(p.SNI.Allow, ", ")))
	}

	if p.UDP.Mode != profile.UDPPass {
		rules = append(rules, fmt.Sprintf("UDP outside ports %v: %s", p.UDP.AllowedPorts, p.UDP.Mode))
	}

	if p.Mismatch.Enabled {
		rules = append(rules, fmt.Sprintf("REALITY-style EOF %s after the SYN", p.Mismatch.EOFAfter.D()))
	}

	rules = append(rules, dnsRules(p)...)

	if p.FullyEncrypted.Enabled {
		rules = append(rules, "fully-encrypted heuristic on the first TCP payload")
	}

	if p.Allowlist.Enabled {
		rules = append(rules, "shutdown allowlist: DNS and TLS on 443 to "+strings.Join(p.Allowlist.Names, ", "))
	}

	if only := p.ICMPOnly; only.Enabled {
		rules = append(rules, fmt.Sprintf("only ICMP passes: TCP and UDP flows cut after %d packets, "+
			"ICMP towards the client capped at %d packets a second", only.FlowPackets, only.DownPPS))
	}

	if len(rules) == 0 {
		rules = append(rules, "none")
	}

	fmt.Fprintf(b, "- Filter rules: %s.\n", strings.Join(rules, "; "))
}

// dnsRules describes the profile's rules on DNS.
func dnsRules(p profile.Profile) []string {
	var rules []string

	if p.DNS.Forge {
		rules = append(rules, fmt.Sprintf("plain DNS forged to %s after %s", p.DNS.Sinkhole, p.DNS.Delay.D()))
	}

	if p.DNSOnly.Enabled {
		resolvers := make([]string, len(p.DNSOnly.Resolvers))
		for i, r := range p.DNSOnly.Resolvers {
			resolvers[i] = r.String()
		}

		rules = append(rules, "only DNS to "+strings.Join(resolvers, ", ")+" passes")
	}

	if n := p.DNS.Base32Cut.Queries; n > 0 {
		rules = append(rules, fmt.Sprintf("a DNS flow is cut once more than %d of its last %d query names look like base32",
			n, 2*n)) //nolint:mnd // the window is twice the threshold, as in the filter
	}

	return rules
}

func rate(v float64) string {
	if v == 0 {
		return "none"
	}

	return fmt.Sprintf("%g Mbit/s", v)
}

func writeSummaryRow(b *strings.Builder, s Scenario) {
	echo, eok := s.Find("echo")
	https, hok := s.Find("https")
	down, dok := s.Find("download")
	up, uok := s.Find("upload")
	passed, total := s.Passed()

	leaked := "–"
	if s.Leaked != nil {
		leaked = fmt.Sprintf("%d flows", *s.Leaked)
	}

	failover := "–"
	if f := s.Failover; f != nil {
		failover = "never"
		if f.Recovered {
			failover = fmt.Sprintf("%.1f s", f.RecoveryMS/msPerSecond)
		}
	}

	if s.Error != "" {
		fmt.Fprintf(b, "| %s | error: %s | | | | | | | |\n", s.Name, oneLine(s.Error))

		return
	}

	fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %d | %d of %d | %s | %s |\n",
		s.Name, cell(echo, eok, ms(echo.ConnectMS)), cell(https, hok, ms(https.TTFBMS)),
		cell(down, dok, mbps(down.Mbps)), cell(up, uok, mbps(up.Mbps)),
		down.Stalls+up.Stalls, passed, total, leaked, failover)
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", "/")

	const maxLen = 160
	if len(s) > maxLen {
		s = s[:maxLen] + "…"
	}

	return s
}

func writeScenario(b *strings.Builder, s Scenario) {
	fmt.Fprintf(b, "\n## %s\n\n%s\n\n", s.Name, s.Description)

	if s.Error != "" {
		fmt.Fprintf(b, "The scenario failed: `%s`\n", oneLine(s.Error))

		return
	}

	if h := s.House; h != nil {
		writeHouse(b, *h)
	}

	b.WriteString("| Check | Target | Expected | Outcome | Time | TTFB | Mbit/s | Stalls | Note |\n")
	b.WriteString("| --- | --- | --- | --- | --- | --- | --- | --- | --- |\n")

	for _, c := range s.Checks {
		mark := "yes"
		if !c.OK {
			mark = "**no**"
		}

		fmt.Fprintf(b, "| %s | %s | %s | %s (%s) | %s | %s | %s | %d | %s |\n",
			c.Name, c.Target, c.Expect, c.Outcome, mark,
			ms(c.DurationMS), ms(c.TTFBMS), mbps(c.Mbps), c.Stalls, oneLine(c.Error))
	}

	if f := s.Failover; f != nil {
		fmt.Fprintf(b, "\nExit %s was cut %.1f s into the watch. ", f.Exit, f.CutAtMS/msPerSecond)

		if f.Recovered {
			fmt.Fprintf(b, "The group carried traffic again for good %.1f s after the cut "+
				"(the first request after the last failure started then).", f.RecoveryMS/msPerSecond)
		} else {
			b.WriteString("No request succeeded after the last failure before the watch ended.")
		}

		fmt.Fprintf(b, " %d of %d requests failed.\n", f.Failed, f.Requests)
	}

	if s.Leaked != nil {
		fmt.Fprintf(b, "\nNew flows from the client to anything but an exit: %d.\n", *s.Leaked)
	}

	if s.Invalid != nil {
		fmt.Fprintf(b, "\nPackets that connection tracking found invalid: %d.\n", *s.Invalid)
	}
}

func writeHouse(b *strings.Builder, h scenario.HousePlan) {
	b.WriteString("House exits moved into the lab:\n\n")

	for _, e := range h.Exits {
		fmt.Fprintf(b, "- `%s` (%s, port %d) now dials %s", e.Tag, e.Type, e.Port, e.Lab)

		if e.ECH {
			b.WriteString(", with a new ECH key")
		}

		b.WriteString("\n")
	}

	if len(h.Stubbed) > 0 {
		fmt.Fprintf(b, "\nAlways failing in the lab: %s.\n", strings.Join(h.Stubbed, ", "))
	}

	for _, n := range h.Notes {
		fmt.Fprintf(b, "- %s\n", n)
	}

	b.WriteString("\n")
}

func writeFilter(b *strings.Builder, f FilterSummary) {
	b.WriteString("\n## Filter\n\n")
	fmt.Fprintf(b, "The filter program saw %d queued packets in %d flows and forged %d packets.\n\n",
		f.Stats.Packets, f.Stats.Flows, f.Stats.Injected)

	if len(f.Stats.Kinds) > 0 {
		kinds := make([]string, 0, len(f.Stats.Kinds))
		for k := range f.Stats.Kinds {
			kinds = append(kinds, string(k))
		}

		slices.Sort(kinds)
		b.WriteString("| Event | Count |\n| --- | --- |\n")

		for _, k := range kinds {
			fmt.Fprintf(b, "| %s | %d |\n", k, f.Stats.Kinds[filter.Kind(k)])
		}
	}

	if len(f.Events) == 0 {
		return
	}

	const shown = 40

	b.WriteString("\n| Event | Flow | Server name | JA4 | Detail |\n| --- | --- | --- | --- | --- |\n")

	for _, e := range f.Events[:min(shown, len(f.Events))] {
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n", e.Kind, e.Flow, e.SNI, e.JA4, e.Detail)
	}

	if len(f.Events) > shown {
		fmt.Fprintf(b, "\n%d more events are in the JSON file.\n", len(f.Events)-shown)
	}
}
