package report

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/pasadizo-net/lab/internal/domain/scenario"
)

// Thresholds of a regression: a rate that falls, or a time that rises, by
// more than this share counts.
const (
	RateThreshold = 0.2
	TimeThreshold = 0.2
)

// Row compares one value of two runs.
type Row struct {
	Scenario string `json:"scenario"`
	Check    string `json:"check"`
	Metric   string `json:"metric"`
	Before   string `json:"before"`
	After    string `json:"after"`
	// Change is the relative change of a number, or zero.
	Change float64 `json:"change"`
	// Regression is true when the change is for the worse beyond the
	// thresholds, or an outcome stopped matching its expectation.
	Regression bool `json:"regression"`
}

// Comparison is the difference between two runs.
type Comparison struct {
	Before  string   `json:"before"`
	After   string   `json:"after"`
	Rows    []Row    `json:"rows"`
	Missing []string `json:"missing,omitzero"`
}

// Regressions counts the rows that got worse.
func (c Comparison) Regressions() int {
	n := 0

	for _, r := range c.Rows {
		if r.Regression {
			n++
		}
	}

	return n
}

// Compare compares run b with the earlier run a, scenario by scenario and
// check by check.
func Compare(a, b Run) Comparison {
	c := Comparison{
		Before:  fmt.Sprintf("%s %s (%s)", a.Profile.Name, a.Started.Format("2006-01-02 15:04"), a.Pasadizo),
		After:   fmt.Sprintf("%s %s (%s)", b.Profile.Name, b.Started.Format("2006-01-02 15:04"), b.Pasadizo),
		Rows:    nil,
		Missing: nil,
	}

	for _, sa := range a.Scenarios {
		sb, ok := b.Find(sa.Name)
		if !ok {
			c.Missing = append(c.Missing, sa.Name)

			continue
		}

		for _, ca := range sa.Checks {
			cb, ok := sb.Find(ca.Name)
			if !ok {
				c.Missing = append(c.Missing, sa.Name+"/"+ca.Name)

				continue
			}

			c.Rows = append(c.Rows, compareCheck(sa.Name, ca, cb)...)
		}

		if sa.Failover != nil && sb.Failover != nil {
			c.Rows = append(c.Rows, compareFailover(sa.Name, *sa.Failover, *sb.Failover))
		}

		if sa.Leaked != nil && sb.Leaked != nil && *sa.Leaked != *sb.Leaked {
			c.Rows = append(c.Rows, Row{
				Scenario: sa.Name, Check: "", Metric: "left the tunnel",
				Before: strconv.FormatUint(*sa.Leaked, 10), After: strconv.FormatUint(*sb.Leaked, 10),
				Change: 0, Regression: *sb.Leaked > *sa.Leaked,
			})
		}
	}

	return c
}

func compareCheck(name string, a, b Check) []Row {
	var rows []Row

	if a.Outcome != b.Outcome || a.OK != b.OK {
		rows = append(rows, Row{
			Scenario: name, Check: a.Name, Metric: "outcome",
			Before: string(a.Outcome), After: string(b.Outcome),
			Change: 0, Regression: a.OK && !b.OK,
		})
	}

	if a.Outcome != scenario.OK || b.Outcome != scenario.OK {
		return rows
	}

	if a.Mbps > 0 && b.Mbps > 0 {
		change := b.Mbps/a.Mbps - 1
		rows = append(rows, Row{
			Scenario: name, Check: a.Name, Metric: "Mbit/s",
			Before: mbps(a.Mbps), After: mbps(b.Mbps),
			Change: change, Regression: change < -RateThreshold,
		})
	}

	if a.TTFBMS > 0 && b.TTFBMS > 0 {
		change := b.TTFBMS/a.TTFBMS - 1
		rows = append(rows, Row{
			Scenario: name, Check: a.Name, Metric: "TTFB",
			Before: ms(a.TTFBMS), After: ms(b.TTFBMS),
			Change: change, Regression: change > TimeThreshold,
		})
	}

	if a.Stalls != b.Stalls {
		rows = append(rows, Row{
			Scenario: name, Check: a.Name, Metric: "stalls",
			Before: strconv.Itoa(a.Stalls), After: strconv.Itoa(b.Stalls),
			Change: 0, Regression: b.Stalls > a.Stalls,
		})
	}

	return rows
}

func compareFailover(name string, a, b Failover) Row {
	row := Row{
		Scenario: name, Check: "", Metric: "failover",
		Before: failoverText(a), After: failoverText(b), Change: 0, Regression: a.Recovered && !b.Recovered,
	}

	if a.Recovered && b.Recovered && a.RecoveryMS > 0 {
		row.Change = b.RecoveryMS/a.RecoveryMS - 1
		row.Regression = row.Change > TimeThreshold
	}

	return row
}

func failoverText(f Failover) string {
	if !f.Recovered {
		return "never"
	}

	return fmt.Sprintf("%.1f s", f.RecoveryMS/msPerSecond)
}

// Markdown writes the comparison for a person.
func (c Comparison) Markdown() string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Pasadizo Lab comparison\n\nBefore: %s\n\nAfter: %s\n\n", c.Before, c.After)
	fmt.Fprintf(&b, "%d of %d compared values got worse beyond %.0f %%.\n\n",
		c.Regressions(), len(c.Rows), RateThreshold*percent)

	if len(c.Rows) > 0 {
		b.WriteString("| Scenario | Check | Metric | Before | After | Change | Worse |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- | --- |\n")

		for _, r := range c.Rows {
			change := "–"
			if r.Change != 0 {
				change = fmt.Sprintf("%+.0f %%", r.Change*percent)
			}

			worse := ""
			if r.Regression {
				worse = "**yes**"
			}

			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s |\n",
				r.Scenario, r.Check, r.Metric, r.Before, r.After, change, worse)
		}
	}

	if len(c.Missing) > 0 {
		fmt.Fprintf(&b, "\nOnly in the first run: %s.\n", strings.Join(c.Missing, ", "))
	}

	return b.String()
}
