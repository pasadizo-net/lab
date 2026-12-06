//go:build linux

// Package nfq connects the filter engine to the kernel: it reads the packets
// nftables queues in the filter namespace, gives each to the engine, sets the
// verdict and sends the packets the engine forges on a raw socket.
package nfq

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	nfqueue "github.com/florianl/go-nfqueue/v2"
	"github.com/mdlayher/netlink"

	"github.com/pasadizo-net/lab/internal/domain/filter"
	"github.com/pasadizo-net/lab/internal/domain/profile"
)

const (
	maxPacket   = 0xffff
	maxQueueLen = 4096
	tick        = 5 * time.Millisecond
	ipv4DstOff  = 16
	ipv4DstEnd  = 20
	summaryMode = 0o600
)

// Config sets up the filter program.
type Config struct {
	Profile profile.Profile `json:"profile"`
	Queue   uint16          `json:"queue"`
	// ClientLink is the filter's interface towards the client: packets that
	// enter on it go up.
	ClientLink string `json:"client_link"`
	// StatsPath is where the program writes its stats and log when it stops.
	StatsPath string `json:"stats_path"`
}

// Summary is what the program writes when it stops.
type Summary struct {
	Stats  filter.Stats   `json:"stats"`
	Events []filter.Event `json:"events"`
}

// errVerdict reports a verdict the kernel refused.
var errVerdict = errors.New("nfq: verdict")

// Run runs the filter program until ctx ends; it prints "ready" once it is
// bound to the queue.
func Run(ctx context.Context, cfg Config) error {
	link, err := net.InterfaceByName(cfg.ClientLink)
	if err != nil {
		return fmt.Errorf("nfq: client link: %w", err)
	}

	raw, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_RAW)
	if err != nil {
		return fmt.Errorf("nfq: raw socket: %w", err)
	}

	defer func() { _ = syscall.Close(raw) }()

	nf, err := nfqueue.Open(&nfqueue.Config{
		NfQueue:      cfg.Queue,
		MaxPacketLen: maxPacket,
		MaxQueueLen:  maxQueueLen,
		Copymode:     nfqueue.NfQnlCopyPacket,
		Flags:        nfqueue.NfQaCfgFlagFailOpen,
		WriteTimeout: 50 * time.Millisecond, //nolint:mnd // a verdict is local and fast
	})
	if err != nil {
		return fmt.Errorf("nfq: opening queue %d: %w", cfg.Queue, err)
	}

	defer func() { _ = nf.Close() }()

	err = nf.SetOption(netlink.NoENOBUFS, true)
	if err != nil {
		return fmt.Errorf("nfq: %w", err)
	}

	engine := filter.New(filter.Config{Profile: cfg.Profile, Random: rand.Float64})
	//nolint:gosec // interface indexes are small
	f := &program{engine: engine, nf: nf, raw: raw, link: uint32(link.Index), mu: sync.Mutex{}}

	err = nf.RegisterWithErrorFunc(ctx, f.hook, func(e error) int {
		if ctx.Err() == nil {
			slog.WarnContext(ctx, "queue", "err", e)
		}

		return 0
	})
	if err != nil {
		return fmt.Errorf("nfq: binding queue %d: %w", cfg.Queue, err)
	}

	_, _ = fmt.Fprintln(os.Stdout, "ready")

	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return f.writeSummary(cfg.StatsPath)
		case now := <-ticker.C:
			f.mu.Lock()
			out := f.engine.Tick(now)
			f.mu.Unlock()
			f.send(out)
		}
	}
}

type program struct {
	engine *filter.Engine
	nf     *nfqueue.Nfqueue
	raw    int
	link   uint32
	mu     sync.Mutex
}

func (f *program) hook(a nfqueue.Attribute) int {
	if a.PacketID == nil {
		return 0
	}

	id := *a.PacketID

	if a.Payload == nil {
		_ = f.nf.SetVerdict(id, nfqueue.NfAccept)

		return 0
	}

	dir := filter.Down
	if a.InDev != nil && *a.InDev == f.link {
		dir = filter.Up
	}

	f.mu.Lock()
	v, out := f.engine.Packet(time.Now(), dir, *a.Payload)
	f.mu.Unlock()

	f.send(out)

	err := f.verdict(id, v)
	if err != nil {
		slog.Warn("verdict", "err", err)
	}

	return 0
}

// verdict tells the kernel what to do. A decision for the whole flow repeats
// the packet with an fwmark; the ruleset copies it into the conntrack mark.
func (f *program) verdict(id uint32, v filter.Verdict) error {
	var err error

	switch {
	case v.Mark != filter.MarkNone:
		err = f.nf.SetVerdictWithOption(id, nfqueue.NfRepeat, nfqueue.WithMark(uint32(v.Mark)))
	case v.Accept:
		err = f.nf.SetVerdict(id, nfqueue.NfAccept)
	default:
		err = f.nf.SetVerdict(id, nfqueue.NfDrop)
	}

	if err != nil {
		return fmt.Errorf("%w: %w", errVerdict, err)
	}

	return nil
}

// send writes forged IPv4 packets on the raw socket.
func (f *program) send(packets [][]byte) {
	for _, p := range packets {
		if len(p) < ipv4DstEnd {
			continue
		}

		dst := netip.AddrFrom4([4]byte(p[ipv4DstOff:ipv4DstEnd]))

		err := syscall.Sendto(f.raw, p, 0, &syscall.SockaddrInet4{Port: 0, Addr: dst.As4()})
		if err != nil {
			slog.Warn("inject", "dst", dst, "err", err)
		}
	}
}

func (f *program) writeSummary(path string) error {
	f.mu.Lock()
	s := Summary{Stats: f.engine.Stats(), Events: f.engine.Events()}
	f.mu.Unlock()

	b, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("nfq: summary: %w", err)
	}

	err = os.WriteFile(path, b, summaryMode)
	if err != nil {
		return fmt.Errorf("nfq: summary: %w", err)
	}

	return nil
}
