//go:build linux

package runner_test

import (
	"testing"
	"time"

	"github.com/pasadizo-net/lab/internal/infra/probe"
	"github.com/pasadizo-net/lab/internal/infra/runner"
)

func TestFailover(t *testing.T) {
	t.Parallel()

	start := time.UnixMilli(1_000_000)
	cut := start.Add(5 * time.Second)

	at := func(ms int64, ok bool) probe.WatchSample {
		return probe.WatchSample{UnixMS: start.UnixMilli() + ms, OK: ok, MS: 10}
	}

	cases := []struct {
		name      string
		samples   []probe.WatchSample
		recovered bool
		recovery  float64
		failed    int
	}{
		{"seamless", []probe.WatchSample{at(4000, true), at(5250, true)}, true, 0, 0},
		{"recovers", []probe.WatchSample{
			at(4500, true), at(5000, false), at(7000, false), at(9000, true), at(9250, true),
		}, true, 4000, 2},
		{"never", []probe.WatchSample{at(4500, true), at(5500, false), at(7500, false)}, false, 0, 2},
		{"failure before the cut is ignored", []probe.WatchSample{at(1000, false), at(5250, true)}, true, 0, 0},
		{"no samples", nil, false, 0, 0},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			f := runner.Failover("198.18.1.1", start, cut, c.samples)

			if f.Recovered != c.recovered || f.RecoveryMS != c.recovery || f.Failed != c.failed {
				t.Fatalf("got recovered=%v recovery=%v failed=%d, want %v %v %d",
					f.Recovered, f.RecoveryMS, f.Failed, c.recovered, c.recovery, c.failed)
			}

			if f.CutAtMS != 5000 || f.Requests != len(c.samples) {
				t.Fatalf("got cut at %v and %d requests", f.CutAtMS, f.Requests)
			}
		})
	}
}
