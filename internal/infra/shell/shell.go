//go:build linux

// Package shell runs the plan's commands and the lab's long-running
// processes, each in its namespace through `ip netns exec`.
//
// The lab calls ip, tc, nft and ethtool rather than speaking netlink itself:
// the commands are what an operator would type, the report prints them, and
// they are short.
package shell

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/pasadizo-net/lab/internal/domain/netplan"
)

// ErrNotReady means a process did not say it was ready in time.
var ErrNotReady = errors.New("shell: process not ready")

// logMode keeps a process's log, which may hold addresses and names of the
// run, readable by the owner only.
const logMode = 0o600

// argv returns the full command line of c.
func argv(c netplan.Command) []string {
	if c.NS == "" {
		return c.Argv
	}

	return append([]string{"ip", "netns", "exec", c.NS}, c.Argv...)
}

// Run runs one command and returns its standard output.
func Run(ctx context.Context, c netplan.Command) ([]byte, error) {
	args := argv(c)
	cmd := exec.CommandContext(ctx, args[0], args[1:]...) //nolint:gosec // the plan's own commands

	var stdout, stderr bytes.Buffer

	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	}

	slog.DebugContext(ctx, "run", "cmd", c.String())

	err := cmd.Run()
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %s", c.String(), err, strings.TrimSpace(stderr.String()))
	}

	return stdout.Bytes(), nil
}

// RunAll runs commands in order and stops at the first failure.
func RunAll(ctx context.Context, cmds []netplan.Command) error {
	for _, c := range cmds {
		_, err := Run(ctx, c)
		if err != nil {
			return err
		}
	}

	return nil
}

// Proc is a long-running process of the lab.
type Proc struct {
	name   string
	cmd    *exec.Cmd
	done   chan struct{}
	exited atomic.Bool
	stop   sync.Once
	log    string
}

// Start starts argv in namespace ns with its output in logPath. When ready
// is not empty, Start waits until the process prints a line equal to it on
// its standard output.
func Start(ctx context.Context, name, ns string, args []string, logPath, ready string) (*Proc, error) {
	full := argv(netplan.Command{NS: ns, Argv: args, Stdin: ""})
	//nolint:gosec // the lab starts its own agents and the configured pasadizo binary
	cmd := exec.CommandContext(ctx, full[0], full[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 3 * time.Second //nolint:mnd // time to stop before SIGKILL

	//nolint:gosec // a log in the run's directory
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, logMode)
	if err != nil {
		return nil, fmt.Errorf("shell: %s log: %w", name, err)
	}

	cmd.Stderr = logFile

	var stdout io.ReadCloser

	if ready != "" {
		stdout, err = cmd.StdoutPipe()
		if err != nil {
			_ = logFile.Close()

			return nil, fmt.Errorf("shell: %s: %w", name, err)
		}
	} else {
		cmd.Stdout = logFile
	}

	slog.DebugContext(ctx, "start", "name", name, "cmd", strings.Join(full, " "))

	err = cmd.Start()
	if err != nil {
		_ = logFile.Close()

		return nil, fmt.Errorf("shell: starting %s: %w", name, err)
	}

	p := &Proc{name: name, cmd: cmd, done: make(chan struct{}), exited: atomic.Bool{}, stop: sync.Once{}, log: logPath}

	go func() {
		_ = cmd.Wait()

		p.exited.Store(true)
		close(p.done)

		_ = logFile.Close()
	}()

	if ready == "" {
		return p, nil
	}

	return p, p.waitReady(stdout, ready, logFile)
}

// Exited reports whether the process has ended.
func (p *Proc) Exited() bool {
	return p.exited.Load()
}

// Stop sends SIGTERM to the process group, waits up to three seconds, then
// sends SIGKILL.
func (p *Proc) Stop() {
	p.stop.Do(func() {
		_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGTERM)

		select {
		case <-p.done:
		case <-time.After(3 * time.Second): //nolint:mnd // grace period
			_ = syscall.Kill(-p.cmd.Process.Pid, syscall.SIGKILL)
			<-p.done
		}
	})
}

// Tail returns the last lines of the process's log.
func (p *Proc) Tail() string {
	const maxBytes = 1500

	b, err := os.ReadFile(p.log)
	if err != nil {
		return ""
	}

	if len(b) > maxBytes {
		b = b[len(b)-maxBytes:]
	}

	return strings.TrimSpace(string(b))
}

func (p *Proc) waitReady(stdout io.Reader, ready string, rest io.Writer) error {
	const timeout = 10 * time.Second

	got := make(chan bool, 1)

	go func() {
		sc := bufio.NewScanner(stdout)
		ok := false

		for sc.Scan() {
			if !ok && sc.Text() == ready {
				ok = true
				got <- true

				continue
			}

			_, _ = fmt.Fprintln(rest, sc.Text())
		}

		if !ok {
			got <- false
		}
	}()

	select {
	case ok := <-got:
		if ok {
			return nil
		}
	case <-time.After(timeout):
	}

	p.Stop()

	return fmt.Errorf("%w: %s: %s", ErrNotReady, p.name, p.Tail())
}
