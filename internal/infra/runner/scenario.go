//go:build linux

package runner

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/pasadizo-net/lab/configs"
	"github.com/pasadizo-net/lab/internal/domain/netplan"
	"github.com/pasadizo-net/lab/internal/domain/report"
	"github.com/pasadizo-net/lab/internal/domain/scenario"
	"github.com/pasadizo-net/lab/internal/infra/probe"
	"github.com/pasadizo-net/lab/internal/infra/shell"
)

const (
	serverSettle = 700 * time.Millisecond
	proxyWait    = 8 * time.Second
	watchFor     = 16 * time.Second
	watchEvery   = 250 * time.Millisecond
	cutAfter     = 5 * time.Second
	secretBytes  = 16
	httpPort     = 80
)

var errExited = errors.New("runner: process exited")

// pair is the server and client configuration of a tunnel scenario.
type pair struct {
	server, client []byte
	cut            netip.Addr
}

// scenario runs one scenario and never fails the whole run: an error is
// recorded in the scenario's report.
func (r *runner) scenario(ctx context.Context, e env, s scenario.Scenario) report.Scenario {
	slog.InfoContext(ctx, "scenario", "profile", e.prof.Name, "name", s.Name)

	out := report.Scenario{
		Name: s.Name, Description: s.Description, Kind: s.Kind, Checks: nil,
		Failover: nil, Leaked: nil, Invalid: nil, House: nil, Error: "",
	}

	if e.house != nil && s.Kind == scenario.House {
		out.House = &e.house.plan
	}

	err := r.runScenario(ctx, e, s, &out)
	if err != nil {
		out.Error = err.Error()
		slog.WarnContext(ctx, "scenario failed", "name", s.Name, "err", err)
	}

	return out
}

// probeConfig returns the probe's checks for s, with the smaller transfers
// and longer timeouts of a DNS tunnel when s runs through the resolver.
func (r *runner) probeConfig(e env, s scenario.Scenario) probe.Config {
	checks := scenario.Checks(r.plan, s.Kind)
	if s.ViaResolver {
		checks = scenario.Slow(checks)
	}

	return probe.Config{
		Checks: checks, Proxy: "", CAPath: e.certs.CA, Sinkhole: r.plan.Sinkhole, Wait: proxyWait, Watch: nil,
		Slow: s.ViaResolver,
	}
}

func (r *runner) runScenario(ctx context.Context, e env, s scenario.Scenario, out *report.Scenario) error {
	cfg := r.probeConfig(e, s)

	if s.Kind == scenario.Direct {
		return r.measure(ctx, e, s, cfg, out)
	}

	p, err := r.configs(e, s)
	if err != nil {
		return err
	}

	dir := filepath.Join(e.dir, s.Name)

	stop, err := r.startPasadizo(ctx, dir, s.Server, p)
	if err != nil {
		return err
	}

	defer stop()

	undo, err := r.resolverEndpoint(ctx, s)
	if err != nil {
		return err
	}

	defer undo()

	err = r.resetCounters(ctx)
	if err != nil {
		return err
	}

	cfg.Proxy = netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), mixedPort).String()

	err = r.measure(ctx, e, s, cfg, out)
	if err != nil {
		return err
	}

	if s.Cuts() {
		out.Failover, err = r.failover(ctx, e, cfg, p.cut)
		if err != nil {
			return err
		}
	}

	return r.readCounters(ctx, out)
}

// readCounters fills the leaked and invalid counts of a scenario.
func (r *runner) readCounters(ctx context.Context, out *report.Scenario) error {
	leaked, err := r.counter(ctx, r.plan.ReadLeaked())
	if err != nil {
		return err
	}

	out.Leaked = &leaked

	invalid, err := r.counter(ctx, r.plan.ReadInvalid())
	if err != nil {
		return err
	}

	out.Invalid = &invalid

	return nil
}

// resolverEndpoint makes the resolver a tunnel endpoint while a DNS tunnel
// runs, so its flows to the resolver do not count as leaked. The returned
// function undoes it.
func (r *runner) resolverEndpoint(ctx context.Context, s scenario.Scenario) (func(), error) {
	if !s.ViaResolver {
		return func() {}, nil
	}

	_, err := shell.Run(ctx, r.plan.AddEndpoint(r.plan.Resolver))
	if err != nil {
		return nil, err //nolint:wrapcheck // shell names the command
	}

	return func() { _, _ = shell.Run(context.WithoutCancel(ctx), r.plan.DeleteEndpoint(r.plan.Resolver)) }, nil
}

// measure runs the probe and fills the checks with their expected outcomes.
func (r *runner) measure(
	ctx context.Context, e env, s scenario.Scenario, cfg probe.Config, out *report.Scenario,
) error {
	var res probe.Output

	err := r.runProbe(ctx, e.dir, s.Name, cfg, &res)
	if err != nil {
		return err
	}

	for i, c := range res.Results {
		if i < len(cfg.Checks) {
			c.Expect = scenario.Expect(e.prof, s.Kind, cfg.Checks[i])
		}

		c.OK = c.Outcome == c.Expect
		out.Checks = append(out.Checks, c)
	}

	return nil
}

func (r *runner) runProbe(ctx context.Context, dir, name string, cfg probe.Config, res *probe.Output) error {
	path, err := writeJSON(dir, name+"-probe.json", cfg)
	if err != nil {
		return err
	}

	b, err := shell.Run(ctx, cmdIn(r.plan.Client, r.self, "agent", "probe", "--config", path))
	if err != nil {
		return err //nolint:wrapcheck // shell names the command
	}

	err = json.Unmarshal(b, res)
	if err != nil {
		return fmt.Errorf("runner: probe output: %w", err)
	}

	return nil
}

// configs renders the scenario's Pasadizo configurations.
func (r *runner) configs(e env, s scenario.Scenario) (pair, error) {
	if s.Kind == scenario.House {
		return r.houseConfigs(e)
	}

	dnsKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return pair{}, fmt.Errorf("runner: DNS tunnel key: %w", err)
	}

	assets := scenario.Assets{
		Exits: r.plan.Exits, Port: exitPort, Password: secret(), ObfsPassword: secret(), ServerName: exitName,
		CertPath: e.certs.Cert, KeyPath: e.certs.Key, CAPath: e.certs.CA,
		ECHConfigPath: e.ech.ConfigPath, ECHKeyPath: e.ech.KeyPath, MixedPort: mixedPort, TestURL: r.testURL(),
		Resolver: r.plan.Resolver, Zone: e.prof.Resolver.Zone,
		DNSPrivateKey: hex.EncodeToString(dnsKey.Bytes()), DNSPublicKey: hex.EncodeToString(dnsKey.PublicKey().Bytes()),
	}

	p := pair{server: nil, client: nil, cut: r.plan.Exits[0]}

	for _, side := range []struct {
		file string
		dst  *[]byte
	}{{"server.json", &p.server}, {"client.json", &p.client}} {
		tmpl, rerr := configs.FS.ReadFile("scenarios/" + s.Template + "/" + side.file)
		if rerr != nil {
			return p, fmt.Errorf("runner: template: %w", rerr)
		}

		*side.dst, err = scenario.Render(s.Name+"/"+side.file, tmpl, assets)
		if err != nil {
			return p, err //nolint:wrapcheck // scenario names the template
		}
	}

	return p, nil
}

func (r *runner) houseConfigs(e env) (pair, error) {
	if e.house == nil {
		return pair{}, ErrHouseMissing
	}

	client, server, err := scenario.RewriteHouse(e.house.raw, e.house.plan, scenario.HouseAssets{
		CAPath: e.certs.CA, CertPath: e.certs.Cert, KeyPath: e.certs.Key, MixedPort: mixedPort,
		TestURL: r.testURL(), ECH: e.house.ech, Outbound: r.opts.HouseOutbound,
	})
	if err != nil {
		return pair{}, err //nolint:wrapcheck // scenario names itself
	}

	first, _ := e.house.plan.FirstExit()

	return pair{server: server, client: client, cut: first}, nil
}

// secret returns a random password for one run.
func secret() string {
	return rand.Text()[:secretBytes]
}

// startPasadizo checks both configurations, then starts the server and the
// client. The returned function stops them. A gost server is started with
// the kernel's echo replies off in the server namespace, as gost's ICMP
// tunnel asks of its host; they are on again when it stops.
func (r *runner) startPasadizo(ctx context.Context, dir string, kind scenario.Server, p pair) (func(), error) {
	err := os.MkdirAll(dir, dirMode)
	if err != nil {
		return nil, fmt.Errorf("runner: %w", err)
	}

	serverPath, clientPath := filepath.Join(dir, "server.json"), filepath.Join(dir, "client.json")

	err = errors.Join(os.WriteFile(serverPath, p.server, fileMode), os.WriteFile(clientPath, p.client, fileMode))
	if err != nil {
		return nil, fmt.Errorf("runner: %w", err)
	}

	checks := []string{serverPath, clientPath}
	serverName, serverArgv := "pasadizo-server", []string{r.pasadizo, "run", "-c", serverPath}

	if kind == scenario.ServerGost {
		checks = []string{clientPath}
		serverName = "gost-server"
		serverArgv = []string{r.gost, "-C", serverPath}

		_, err = shell.Run(ctx, echoReplies(r.plan.Server, false))
		if err != nil {
			return nil, err //nolint:wrapcheck // shell names the command
		}
	}

	for _, path := range checks {
		_, err = shell.Run(ctx, cmdIn("", r.pasadizo, "check", "-c", path))
		if err != nil {
			return nil, err //nolint:wrapcheck // shell names the command
		}
	}

	restore := func() {
		if kind == scenario.ServerGost {
			_, _ = shell.Run(context.WithoutCancel(ctx), echoReplies(r.plan.Server, true))
		}
	}

	server, err := r.startOne(ctx, serverName, r.plan.Server, serverArgv, filepath.Join(dir, "server.log"))
	if err != nil {
		restore()

		return nil, err
	}

	client, err := r.startOne(ctx, "pasadizo-client", r.plan.Client, []string{r.pasadizo, "run", "-c", clientPath},
		filepath.Join(dir, "client.log"))
	if err != nil {
		server.Stop()
		restore()

		return nil, err
	}

	return func() {
		client.Stop()
		server.Stop()
		restore()
	}, nil
}

// echoReplies returns the command that turns the kernel's answers to echo
// requests on or off in namespace ns.
func echoReplies(ns string, on bool) netplan.Command {
	ignore := "1"
	if on {
		ignore = "0"
	}

	return cmdIn(ns, "sysctl", "-q", "-w", "net.ipv4.icmp_echo_ignore_all="+ignore)
}

func (r *runner) startOne(ctx context.Context, name, ns string, argv []string, log string) (*shell.Proc, error) {
	p, err := shell.Start(ctx, name, ns, argv, log, "")
	if err != nil {
		return nil, err //nolint:wrapcheck // shell names the process
	}

	time.Sleep(serverSettle)

	if p.Exited() {
		return nil, fmt.Errorf("%w: %s: %s", errExited, name, p.Tail())
	}

	return p, nil
}

// failover polls through the tunnel, cuts the first exit while it polls and
// measures how long the group takes to carry traffic again.
func (r *runner) failover(ctx context.Context, e env, cfg probe.Config, exit netip.Addr) (*report.Failover, error) {
	cfg.Checks = nil
	cfg.Watch = &probe.Watch{Target: netip.AddrPortFrom(r.plan.Web, httpPort), Duration: watchFor, Interval: watchEvery}

	var (
		wg   sync.WaitGroup
		res  probe.Output
		perr error
	)

	start := time.Now()

	wg.Go(func() { perr = r.runProbe(ctx, e.dir, "failover", cfg, &res) })

	time.Sleep(cutAfter)

	cut := time.Now()

	_, err := shell.Run(ctx, r.plan.Cut(exit))

	wg.Wait()

	_, uerr := shell.Run(context.WithoutCancel(ctx), r.plan.Uncut())

	err = errors.Join(err, perr, uerr)
	if err != nil {
		return nil, err
	}

	f := Failover(exit.String(), start, cut, res.Samples)

	return &f, nil
}

// Failover turns the samples of a watch into the failover report. The
// recovery time runs from the cut to the start of the first request that
// succeeded after the last failure, so the group carried traffic again for
// good.
func Failover(exit string, start, cut time.Time, samples []probe.WatchSample) report.Failover {
	f := report.Failover{
		Exit: exit, CutAtMS: ms(cut.Sub(start)), Recovered: false, RecoveryMS: 0,
		Requests: len(samples), Failed: 0, Samples: make([]report.Sample, 0, len(samples)),
	}

	lastFail := -1

	for i, s := range samples {
		f.Samples = append(f.Samples, report.Sample{AtMS: float64(s.UnixMS - start.UnixMilli()), OK: s.OK, MS: s.MS})

		// A failure that ended before the cut is the line's, not the cut's.
		if !s.OK && s.UnixMS+int64(s.MS) >= cut.UnixMilli() {
			f.Failed++

			lastFail = i
		}
	}

	if lastFail < 0 {
		f.Recovered = len(samples) > 0

		return f
	}

	if lastFail+1 < len(samples) {
		s := samples[lastFail+1]
		f.Recovered = true
		f.RecoveryMS = max(float64(s.UnixMS-cut.UnixMilli()), 0)
	}

	return f
}

func ms(d time.Duration) float64 {
	return float64(d.Microseconds()) / 1000 //nolint:mnd // microseconds to milliseconds
}

// counter reads one of the filter's counters with the command read.
func (r *runner) counter(ctx context.Context, read netplan.Command) (uint64, error) {
	b, err := shell.Run(ctx, read)
	if err != nil {
		return 0, err //nolint:wrapcheck // shell names the command
	}

	var doc struct {
		Nftables []struct {
			Counter *struct {
				Packets uint64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}

	err = json.Unmarshal(b, &doc)
	if err != nil {
		return 0, fmt.Errorf("runner: counter: %w", err)
	}

	for _, o := range doc.Nftables {
		if o.Counter != nil {
			return o.Counter.Packets, nil
		}
	}

	return 0, fmt.Errorf("%w: no counter in nft output", errOutput)
}

// cmdIn builds a command that runs in namespace ns ("" is the sandbox's own).
func cmdIn(ns string, argv ...string) netplan.Command {
	return netplan.Command{NS: ns, Argv: argv, Stdin: ""}
}

// resetCounters zeroes the leaked and invalid counters before a scenario.
func (r *runner) resetCounters(ctx context.Context) error {
	for _, reset := range []netplan.Command{r.plan.ResetLeaked(), r.plan.ResetInvalid()} {
		_, err := shell.Run(ctx, reset)
		if err != nil {
			return err //nolint:wrapcheck // shell names the command
		}
	}

	return nil
}
