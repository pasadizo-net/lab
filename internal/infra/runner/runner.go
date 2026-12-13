//go:build linux

// Package runner runs the lab inside the sandbox: for each profile it builds
// the topology, starts the filter and the targets, runs every scenario,
// tears the topology down and writes the report.
package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/pasadizo-net/lab/internal/domain/netplan"
	"github.com/pasadizo-net/lab/internal/domain/profile"
	"github.com/pasadizo-net/lab/internal/domain/report"
	"github.com/pasadizo-net/lab/internal/domain/scenario"
	"github.com/pasadizo-net/lab/internal/infra/certs"
	"github.com/pasadizo-net/lab/internal/infra/nfq"
	"github.com/pasadizo-net/lab/internal/infra/probe"
	"github.com/pasadizo-net/lab/internal/infra/sandbox"
	"github.com/pasadizo-net/lab/internal/infra/shell"
	"github.com/pasadizo-net/lab/internal/infra/target"
)

const (
	// workDir is on the sandbox's private tmpfs: the run's keys, passwords
	// and logs never reach a disk and vanish with the sandbox.
	workDir    = "/run/pzlab"
	exitName   = "exit.lab.example"
	exitPort   = 8443
	mixedPort  = 2080
	dnsPort    = 53
	reportName = "report.md"
	runName    = "run.json"
	dirMode    = 0o700
	fileMode   = 0o600
	outMode    = 0o755
	reportMode = 0o644
	tool       = "pasadizo-lab"
)

// ErrHouseMissing means the house scenario was asked for without --house.
var ErrHouseMissing = errors.New("runner: the house scenario needs --house <path to the client config>")

// ErrGostMissing means a gost scenario was asked for without --gost.
var ErrGostMissing = errors.New("runner: a gost scenario needs --gost <path to the gost v3 binary>")

// Options set up a run.
type Options struct {
	Profiles  []profile.Profile
	Scenarios []scenario.Scenario
	// Pasadizo is the Pasadizo binary.
	Pasadizo string
	// Gost is the gost v3 binary, for the scenarios whose server is gost.
	Gost string
	// Out is the directory the reports go to.
	Out string
	// House is the path of the house's client configuration, read at run
	// time; HouseOutbound optionally pins the probe to one of its outbounds.
	House         string
	HouseOutbound string
	Mode          sandbox.Mode
	Version       string
}

// Run runs every profile in turn and returns the directories of the reports.
func Run(ctx context.Context, opts Options) ([]string, error) {
	err := preflight(opts)
	if err != nil {
		return nil, err
	}

	self, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("runner: %w", err)
	}

	pasadizo, err := exec.LookPath(opts.Pasadizo)
	if err != nil {
		return nil, fmt.Errorf("runner: pasadizo binary: %w", err)
	}

	r := &runner{opts: opts, self: self, pasadizo: pasadizo, gost: "", plan: netplan.Default()}

	if needsGost(opts.Scenarios) {
		r.gost, err = exec.LookPath(opts.Gost)
		if err != nil {
			return nil, fmt.Errorf("runner: gost binary: %w", err)
		}
	}

	var dirs []string

	for _, prof := range opts.Profiles {
		dir, err := r.profile(ctx, prof)
		if err != nil {
			return dirs, fmt.Errorf("runner: profile %s: %w", prof.Name, err)
		}

		dirs = append(dirs, dir)
	}

	return dirs, nil
}

func preflight(opts Options) error {
	for _, bin := range []string{"ip", "tc", "nft", "ethtool", "sysctl"} {
		_, err := exec.LookPath(bin)
		if err != nil {
			return fmt.Errorf("runner: %s is needed: %w", bin, err)
		}
	}

	for _, s := range opts.Scenarios {
		if s.Kind == scenario.House && opts.House == "" {
			return ErrHouseMissing
		}
	}

	if needsGost(opts.Scenarios) && opts.Gost == "" {
		return ErrGostMissing
	}

	err := sandbox.CheckIsolated()
	if err != nil {
		return fmt.Errorf("runner: %w", err)
	}

	return nil
}

// needsGost reports whether a scenario's server is gost.
func needsGost(scenarios []scenario.Scenario) bool {
	for _, s := range scenarios {
		if s.Server == scenario.ServerGost {
			return true
		}
	}

	return false
}

type runner struct {
	opts     Options
	self     string
	pasadizo string
	gost     string
	plan     netplan.Plan
}

// env is what one profile's scenarios share.
type env struct {
	prof    profile.Profile
	dir     string
	certs   certs.Paths
	ech     scenario.ECHFiles
	house   *houseEnv
	version string
}

// houseEnv is the house configuration and its plan, when the run has one.
type houseEnv struct {
	raw  []byte
	plan scenario.HousePlan
	ech  map[string]scenario.ECHFiles
}

func (r *runner) profile(ctx context.Context, prof profile.Profile) (string, error) {
	started := time.Now()
	slog.InfoContext(ctx, "profile", "name", prof.Name)

	e, err := r.prepare(ctx, prof)
	if err != nil {
		return "", err
	}

	defer func() { _ = os.RemoveAll(e.dir) }()

	setup := r.plan.Setup(prof)

	defer r.teardown(ctx)

	err = shell.RunAll(ctx, setup)
	if err != nil {
		return "", fmt.Errorf("building the topology: %w", err)
	}

	stopAgents, filterSummary, err := r.agents(ctx, e)
	if err != nil {
		return "", err
	}

	var scenarios []report.Scenario

	for _, sc := range r.opts.Scenarios {
		scenarios = append(scenarios, r.scenario(ctx, e, sc))
	}

	stopAgents()

	run := report.Run{
		Schema: report.SchemaVersion, Tool: tool, Version: r.opts.Version, Started: started,
		DurationS: time.Since(started).Seconds(), Sandbox: string(r.opts.Mode), Pasadizo: e.version,
		Profile: prof, Scenarios: scenarios, Filter: filterSummary(), Commands: commandLines(setup),
	}

	return r.write(run)
}

func commandLines(cmds []netplan.Command) []string {
	out := make([]string, 0, len(cmds))
	for _, c := range cmds {
		out = append(out, c.String())
	}

	return out
}

func (r *runner) teardown(ctx context.Context) {
	ctx = context.WithoutCancel(ctx)

	for _, c := range r.plan.Teardown() {
		_, err := shell.Run(ctx, c)
		if err != nil {
			slog.DebugContext(ctx, "teardown", "err", err)
		}
	}
}

// prepare makes the run's directory, certificates and keys.
func (r *runner) prepare(ctx context.Context, prof profile.Profile) (env, error) {
	e := env{
		prof: prof, dir: filepath.Join(workDir, prof.Name), certs: certs.Paths{CA: "", Cert: "", Key: ""},
		ech: scenario.ECHFiles{ConfigPath: "", KeyPath: ""}, house: nil, version: "",
	}

	err := os.MkdirAll(e.dir, dirMode)
	if err != nil {
		return e, fmt.Errorf("work directory: %w", err)
	}

	out, err := exec.CommandContext(ctx, r.pasadizo, "version").Output() //nolint:gosec // the operator names the binary
	if err == nil {
		e.version, _, _ = strings.Cut(strings.TrimSpace(string(out)), "\n")
	}

	names := []string{exitName}
	for n := range r.plan.Names() {
		names = append(names, n)
	}

	if r.opts.House != "" && r.wants(scenario.House) {
		e.house, err = r.prepareHouse(ctx, e.dir)
		if err != nil {
			return e, err
		}

		names = append(names, e.house.plan.ServerNames()...)
	}

	e.certs, err = certs.Write(e.dir, names, r.plan.ServerAddrs())
	if err != nil {
		return e, err //nolint:wrapcheck // certs already names itself
	}

	e.ech, err = r.echKeypair(ctx, e.dir, exitName)

	return e, err
}

func (r *runner) wants(k scenario.Kind) bool {
	for _, s := range r.opts.Scenarios {
		if s.Kind == k {
			return true
		}
	}

	return false
}

func (r *runner) prepareHouse(ctx context.Context, dir string) (*houseEnv, error) {
	raw, err := os.ReadFile(r.opts.House)
	if err != nil {
		return nil, fmt.Errorf("house config: %w", err)
	}

	plan, err := scenario.PlanHouse(raw, r.plan.Exits)
	if err != nil {
		return nil, err //nolint:wrapcheck // scenario names itself
	}

	h := &houseEnv{raw: raw, plan: plan, ech: map[string]scenario.ECHFiles{}}

	for _, name := range plan.ECHNames() {
		files, err := r.echKeypair(ctx, filepath.Join(dir, "house-ech"), name)
		if err != nil {
			return nil, err
		}

		h.ech[name] = files
	}

	return h, nil
}

// echKeypair asks Pasadizo for a new ECH key pair for name and writes its two
// PEM blocks to files.
func (r *runner) echKeypair(ctx context.Context, dir, name string) (scenario.ECHFiles, error) {
	files := scenario.ECHFiles{
		ConfigPath: filepath.Join(dir, name+".ech-config.pem"),
		KeyPath:    filepath.Join(dir, name+".ech-key.pem"),
	}

	err := os.MkdirAll(dir, dirMode)
	if err != nil {
		return files, fmt.Errorf("ech: %w", err)
	}

	//nolint:gosec // the operator names the binary; name is a server name of the run
	out, err := exec.CommandContext(ctx, r.pasadizo, "generate", "ech-keypair", name).Output()
	if err != nil {
		return files, fmt.Errorf("ech: pasadizo generate ech-keypair: %w", err)
	}

	const keysMarker = "-----BEGIN ECH KEYS-----"

	text := string(out)

	i := strings.Index(text, keysMarker)
	if i < 0 {
		return files, fmt.Errorf("%w: no ECH KEYS block", errOutput)
	}

	//nolint:gosec // both paths are under the run's own tmpfs
	err = errors.Join(
		os.WriteFile(files.ConfigPath, []byte(strings.TrimSpace(text[:i])+"\n"), fileMode),
		os.WriteFile(files.KeyPath, []byte(strings.TrimSpace(text[i:])+"\n"), fileMode),
	)
	if err != nil {
		return files, fmt.Errorf("ech: %w", err)
	}

	return files, nil
}

var errOutput = errors.New("runner: unexpected output")

// agents starts the filter and the targets. The returned stop function ends
// both; the summary function then reads what the filter saw.
func (r *runner) agents(ctx context.Context, e env) (func(), func() report.FilterSummary, error) {
	summaryPath := filepath.Join(e.dir, "filter-summary.json")

	filterCfg := nfq.Config{
		Profile: e.prof, Queue: r.plan.Queue, ClientLink: netplan.FilterClientLink, StatsPath: summaryPath,
	}
	targetCfg := target.Config{
		CertPath: e.certs.Cert, KeyPath: e.certs.Key, Resolver: r.plan.Resolver, Names: r.plan.Names(),
		Zone: e.prof.Resolver.Zone, Authority: netip.AddrPortFrom(r.plan.Exits[0], dnsPort),
		Shuffle: e.prof.Resolver.Shuffle, Timeout: e.prof.Resolver.Timeout.D(),
	}

	filterProc, err := startAgent(ctx, r.self, e.dir, "filter", r.plan.Filter, filterCfg)
	if err != nil {
		return nil, nil, err
	}

	targetProc, err := startAgent(ctx, r.self, e.dir, "target", r.plan.Server, targetCfg)
	if err != nil {
		filterProc.Stop()

		return nil, nil, err
	}

	stop := func() {
		targetProc.Stop()
		filterProc.Stop()
	}

	summary := func() report.FilterSummary {
		var s report.FilterSummary

		b, err := os.ReadFile(summaryPath) //nolint:gosec // the run wrote this file itself
		if err != nil {
			slog.WarnContext(ctx, "filter summary", "err", err, "log", filterProc.Tail())

			return s
		}

		err = json.Unmarshal(b, &s)
		if err != nil {
			slog.WarnContext(ctx, "filter summary", "err", err)
		}

		return s
	}

	return stop, summary, nil
}

// agentConfig is the configuration of one of the lab's agents.
type agentConfig interface {
	nfq.Config | target.Config | probe.Config
}

// startAgent starts one of the lab's own agents in ns with its configuration
// in a file, and waits until it is ready.
func startAgent[C agentConfig](ctx context.Context, self, dir, name, ns string, cfg C) (*shell.Proc, error) {
	path, err := writeJSON(dir, name+".json", cfg)
	if err != nil {
		return nil, err
	}

	args := []string{self, "agent", name, "--config", path}

	p, err := shell.Start(ctx, name, ns, args, filepath.Join(dir, name+".log"), "ready")
	if err != nil {
		return nil, err //nolint:wrapcheck // shell names the process
	}

	return p, nil
}

func writeJSON[T agentConfig](dir, name string, v T) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("runner: %s: %w", name, err)
	}

	path := filepath.Join(dir, name)

	err = os.WriteFile(path, b, fileMode)
	if err != nil {
		return "", fmt.Errorf("runner: %w", err)
	}

	return path, nil
}

// write writes the run's Markdown and JSON reports.
func (r *runner) write(run report.Run) (string, error) {
	dir := filepath.Join(r.opts.Out, run.Started.Format("20060102-150405")+"-"+run.Profile.Name)

	err := os.MkdirAll(dir, outMode)
	if err != nil {
		return "", fmt.Errorf("report: %w", err)
	}

	b, err := json.MarshalIndent(run, "", "  ")
	if err != nil {
		return "", fmt.Errorf("report: %w", err)
	}

	err = errors.Join(
		os.WriteFile(filepath.Join(dir, runName), append(b, '\n'), reportMode),
		os.WriteFile(filepath.Join(dir, reportName), []byte(report.Markdown(run)), reportMode),
	)
	if err != nil {
		return "", fmt.Errorf("report: %w", err)
	}

	return dir, nil
}

// testURL is the URL a group's health check fetches.
func (r *runner) testURL() string {
	return "http://" + netip.AddrPortFrom(r.plan.Web, httpPort).String() + "/204"
}
