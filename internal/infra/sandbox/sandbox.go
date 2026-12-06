//go:build linux

// Package sandbox runs the lab in namespaces of its own, so a run cannot
// touch the host's interfaces, routes, qdiscs or nftables tables.
//
// The lab re-executes itself in new network, mount and PID namespaces. In
// the default mode it also creates a user namespace and maps the caller to
// root inside it, so no privilege is needed; in root mode (for hosts that
// forbid unprivileged user namespaces) it skips that step. Inside, it mounts a
// private tmpfs on /run (for `ip netns` and the run's secrets) and a new
// /proc. The lab process is PID 1 of its PID namespace: when it exits, the
// kernel kills every process it started, and the namespaces go with them.
package sandbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"syscall"
)

// Mode says how the sandbox is entered.
type Mode string

// The modes.
const (
	// User creates a user namespace: no privilege needed.
	User Mode = "user-namespace"
	// Root needs real root and skips the user namespace.
	Root Mode = "root"
)

// envMarker tells a re-executed lab that it is inside the sandbox.
const envMarker = "PZLAB_SANDBOX"

// Errors of the sandbox.
var (
	ErrNotRoot    = errors.New("sandbox: root mode needs root")
	ErrNotIsolate = errors.New("sandbox: the network namespace is not empty; refusing to build the lab here")
	ErrOutside    = errors.New("sandbox: this command runs only inside the lab's sandbox")
)

// Inside reports whether the process runs in the sandbox.
func Inside() bool {
	return os.Getenv(envMarker) == "1"
}

// RequireInside fails unless the process runs in the sandbox. The agents of
// the lab call it, so they never run in a host namespace by mistake.
func RequireInside() error {
	if !Inside() {
		return ErrOutside
	}

	return nil
}

// Enter re-executes the lab with args in a new sandbox and waits for it. It
// returns the exit code of the sandboxed lab.
func Enter(ctx context.Context, mode Mode, args []string) (int, error) {
	self, err := os.Executable()
	if err != nil {
		return 1, fmt.Errorf("sandbox: finding the lab binary: %w", err)
	}

	flags := uintptr(syscall.CLONE_NEWNET | syscall.CLONE_NEWNS | syscall.CLONE_NEWPID)
	attr := &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}

	switch mode {
	case Root:
		if os.Geteuid() != 0 {
			return 1, ErrNotRoot
		}
	case User:
		flags |= syscall.CLONE_NEWUSER
		attr.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}}
		attr.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
		attr.GidMappingsEnableSetgroups = false
	}

	attr.Cloneflags = flags

	cmd := exec.CommandContext(ctx, self, args...) //nolint:gosec // the lab re-executes itself
	cmd.Env = append(os.Environ(), envMarker+"=1")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.SysProcAttr = attr

	err = cmd.Run()

	if exit, ok := errors.AsType[*exec.ExitError](err); ok {
		return exit.ExitCode(), nil
	}

	if err != nil {
		return 1, fmt.Errorf("sandbox: starting the lab in new namespaces "+
			"(are unprivileged user namespaces allowed? see --root): %w", err)
	}

	return 0, nil
}

// Prepare sets up the inside of the sandbox: mounts that do not propagate to
// the host, a private /run and a /proc of the new PID namespace. It then
// checks that the network namespace holds nothing but a loopback.
func Prepare() error {
	err := syscall.Mount("", "/", "", syscall.MS_REC|syscall.MS_PRIVATE, "")
	if err != nil {
		return fmt.Errorf("sandbox: making mounts private: %w", err)
	}

	err = syscall.Mount("tmpfs", "/run", "tmpfs", syscall.MS_NOSUID|syscall.MS_NODEV, "mode=0755")
	if err != nil {
		return fmt.Errorf("sandbox: mounting a private /run: %w", err)
	}

	err = syscall.Mount("proc", "/proc", "proc", syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, "")
	if err != nil {
		return fmt.Errorf("sandbox: mounting /proc: %w", err)
	}

	return CheckIsolated()
}

// CheckIsolated fails unless the current network namespace has no interface
// but a loopback. It is the guard that keeps the lab off a host namespace.
func CheckIsolated() error {
	ifaces, err := net.Interfaces()
	if err != nil {
		return fmt.Errorf("sandbox: listing interfaces: %w", err)
	}

	for _, i := range ifaces {
		if i.Flags&net.FlagLoopback == 0 {
			return fmt.Errorf("%w (found %s)", ErrNotIsolate, i.Name)
		}
	}

	return nil
}
