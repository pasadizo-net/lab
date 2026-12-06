package report_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/pasadizo-net/lab/internal/domain/filter"
	"github.com/pasadizo-net/lab/internal/domain/profile"
	"github.com/pasadizo-net/lab/internal/domain/report"
	"github.com/pasadizo-net/lab/internal/domain/scenario"
)

func run(downMbps float64, sniOK bool, recovery float64) report.Run {
	leaked := uint64(0)
	sni := report.Check{Name: "sni-blocked", Probe: "https", Target: "198.18.2.1:443", Filter: true,
		Expect: scenario.Timeout, Outcome: scenario.Timeout, OK: true}

	if !sniOK {
		sni.Outcome, sni.OK = scenario.OK, false
	}

	p := profile.Defaults()
	p.Name = "zitel"

	return report.Run{
		Schema: report.SchemaVersion, Tool: "pasadizo-lab", Version: "test",
		Started: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC), Sandbox: "user-namespace",
		Profile: p,
		Scenarios: []report.Scenario{
			{Name: "direct", Kind: scenario.Direct, Checks: []report.Check{
				{Name: "download", Probe: "download", Target: "198.18.2.1:443", Expect: scenario.OK, Outcome: scenario.OK,
					OK: true, Mbps: downMbps, TTFBMS: 90, Stalls: 1},
				sni,
			}},
			{Name: "group-failover", Kind: scenario.Group, Leaked: &leaked,
				Failover: &report.Failover{Exit: "198.18.1.1", CutAtMS: 5000, Recovered: recovery > 0, RecoveryMS: recovery,
					Requests: 40, Failed: 6}},
		},
		Filter: report.FilterSummary{
			Stats:  filter.Stats{Packets: 10, Flows: 2, Injected: 1, Kinds: map[filter.Kind]uint64{filter.KindSNIBlock: 1}},
			Events: []filter.Event{{Kind: filter.KindSNIBlock, Flow: "tcp a > b", SNI: "blocked.example"}},
		},
		Commands: []string{"ip netns add pzlab-client"},
	}
}

func TestMarkdown(t *testing.T) {
	t.Parallel()

	md := report.Markdown(run(12.5, true, 3200))
	for _, want := range []string{
		"# Pasadizo Lab run: zitel",
		"| direct |",
		"12.5",
		"2 of 2",
		"3.2 s",
		"| sni-block | 1 |",
		"ip netns add pzlab-client",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q", want)
		}
	}
}

func TestJSONRoundTrip(t *testing.T) {
	t.Parallel()

	b, err := json.Marshal(run(10, true, 1000))
	if err != nil {
		t.Fatal(err)
	}

	var back report.Run

	err = json.Unmarshal(b, &back)
	if err != nil {
		t.Fatal(err)
	}

	if s, ok := back.Find("direct"); !ok || len(s.Checks) != 2 {
		t.Fatalf("round trip lost the checks: %+v", back.Scenarios)
	}
}

func TestCompare(t *testing.T) {
	t.Parallel()

	c := report.Compare(run(20, true, 2000), run(10, false, 5000))

	worse := map[string]bool{}
	for _, r := range c.Rows {
		if r.Regression {
			worse[r.Scenario+"/"+r.Check+"/"+r.Metric] = true
		}
	}

	for _, want := range []string{"direct/download/Mbit/s", "direct/sni-blocked/outcome", "group-failover//failover"} {
		if !worse[want] {
			t.Errorf("%s not a regression: %+v", want, c.Rows)
		}
	}

	if !strings.Contains(c.Markdown(), "**yes**") {
		t.Error("markdown does not mark regressions")
	}

	same := report.Compare(run(20, true, 2000), run(21, true, 2100))
	if same.Regressions() != 0 {
		t.Errorf("small changes counted: %+v", same.Rows)
	}
}
