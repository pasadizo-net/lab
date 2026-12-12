// Package probe runs the checks of a scenario from the client namespace,
// either directly or through the Pasadizo client's mixed inbound (HTTP
// CONNECT), and prints the results as JSON.
package probe

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/pasadizo-net/lab/internal/domain/report"
	"github.com/pasadizo-net/lab/internal/domain/scenario"
)

const (
	transferWindow = 8 * time.Second
	dnsTimeout     = 2 * time.Second
	// The timeouts of the checks, normally and through a DNS tunnel.
	filterTimeout       = 4 * time.Second
	requestTimeout      = 10 * time.Second
	transferTimeout     = 15 * time.Second
	slowTimeout         = 30 * time.Second
	slowTransferTimeout = 60 * time.Second
	holdMillis          = 1000
	echoBytes           = 64
	readChunk           = 64 << 10
	bitsPerByte         = 8
	mega                = 1e6
	msPerSecond         = 1000
	proxyPoll           = 100 * time.Millisecond
	watchTimeout        = 2 * time.Second
)

// timeouts are how long the checks wait.
type timeouts struct {
	// filter bounds a check that tests the filter and the echo.
	filter time.Duration
	// request bounds an HTTPS request.
	request time.Duration
	// transfer bounds a download or an upload; the rate is still measured
	// over transferWindow.
	transfer time.Duration
}

// timeoutsFor returns the normal timeouts, or with slow the long ones of a
// DNS tunnel, whose handshake alone takes a few seconds and which carries
// tens of KB/s.
func timeoutsFor(slow bool) timeouts {
	if slow {
		return timeouts{filter: slowTimeout, request: slowTimeout, transfer: slowTransferTimeout}
	}

	return timeouts{filter: filterTimeout, request: requestTimeout, transfer: transferTimeout}
}

// Errors of the probe.
var (
	ErrProxy     = errors.New("probe: proxy refused CONNECT")
	ErrMismatch  = errors.New("probe: echo returned other bytes")
	ErrStatus    = errors.New("probe: unexpected HTTP status")
	ErrNoAnswer  = errors.New("probe: DNS answer without an A record")
	ErrNoProxy   = errors.New("probe: proxy did not come up")
	errUnknownCk = errors.New("probe: unknown check")
)

// Watch asks the probe to poll a URL for a while instead of running checks.
type Watch struct {
	Target   netip.AddrPort `json:"target"`
	Duration time.Duration  `json:"duration"`
	Interval time.Duration  `json:"interval"`
}

// Config sets up the probe.
type Config struct {
	Checks []scenario.Check `json:"checks"`
	// Proxy is the HTTP CONNECT proxy to use, or empty for direct.
	Proxy    string        `json:"proxy,omitzero"`
	CAPath   string        `json:"ca_path"`
	Sinkhole netip.Prefix  `json:"sinkhole"`
	Wait     time.Duration `json:"wait"`
	Watch    *Watch        `json:"watch,omitzero"`
	// Slow gives the checks the long timeouts of a DNS tunnel.
	Slow bool `json:"slow,omitzero"`
}

// WatchSample is one request of a watch, with its wall-clock start.
type WatchSample struct {
	UnixMS int64   `json:"unix_ms"`
	OK     bool    `json:"ok"`
	MS     float64 `json:"ms"`
}

// Output is what the probe prints.
type Output struct {
	Results []report.Check `json:"results,omitzero"`
	Samples []WatchSample  `json:"samples,omitzero"`
}

type prober struct {
	cfg  Config
	pool *x509.CertPool
	t    timeouts
}

// Run runs the probe and writes its output as JSON to w.
func Run(ctx context.Context, cfg Config, w io.Writer) error {
	pem, err := os.ReadFile(cfg.CAPath)
	if err != nil {
		return fmt.Errorf("probe: CA: %w", err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)

	p := &prober{cfg: cfg, pool: pool, t: timeoutsFor(cfg.Slow)}

	if cfg.Proxy != "" {
		err = p.waitProxy(ctx)
		if err != nil {
			return err
		}
	}

	var out Output

	if cfg.Watch != nil {
		out.Samples = p.watch(ctx, *cfg.Watch)
	} else {
		for _, c := range cfg.Checks {
			out.Results = append(out.Results, p.check(ctx, c))
		}
	}

	err = json.NewEncoder(w).Encode(out)
	if err != nil {
		return fmt.Errorf("probe: output: %w", err)
	}

	return nil
}

func (p *prober) waitProxy(ctx context.Context) error {
	deadline := time.Now().Add(p.cfg.Wait)

	var d net.Dialer

	for time.Now().Before(deadline) {
		c, err := d.DialContext(ctx, "tcp", p.cfg.Proxy)
		if err == nil {
			_ = c.Close()

			return nil
		}

		time.Sleep(proxyPoll)
	}

	return fmt.Errorf("%w: %s", ErrNoProxy, p.cfg.Proxy)
}

// dial connects to target, through the proxy when there is one.
func (p *prober) dial(ctx context.Context, target netip.AddrPort) (net.Conn, error) {
	var d net.Dialer

	if p.cfg.Proxy == "" {
		c, err := d.DialContext(ctx, "tcp4", target.String())
		if err != nil {
			return nil, fmt.Errorf("probe: dial: %w", err)
		}

		return c, nil
	}

	c, err := d.DialContext(ctx, "tcp4", p.cfg.Proxy)
	if err != nil {
		return nil, fmt.Errorf("probe: proxy: %w", err)
	}

	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	}

	_, err = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	if err != nil {
		_ = c.Close()

		return nil, fmt.Errorf("probe: proxy: %w", err)
	}

	br := bufio.NewReader(c)

	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = c.Close()

		return nil, fmt.Errorf("probe: proxy: %w", err)
	}

	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_ = c.Close()

		return nil, fmt.Errorf("%w: %s", ErrProxy, resp.Status)
	}

	_ = c.SetDeadline(time.Time{})

	return &bufferedConn{Conn: c, r: br}, nil
}

// bufferedConn reads first what the CONNECT reader buffered.
type bufferedConn struct {
	net.Conn

	r *bufio.Reader
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err != nil {
		return n, fmt.Errorf("probe: read: %w", err)
	}

	return n, nil
}

func (p *prober) check(ctx context.Context, c scenario.Check) report.Check {
	r := report.Check{
		Name: c.Name, Probe: c.Probe, Target: c.Target.String(), Filter: c.Filter, Expect: "", Outcome: "", OK: false,
		DurationMS: 0, ConnectMS: 0, TTFBMS: 0, Bytes: 0, Mbps: 0, Stalls: 0, StallMS: 0, Error: "",
	}
	start := time.Now()

	var err error

	switch c.Probe {
	case scenario.ProbeEcho:
		err = p.echo(ctx, c, &r)
	case scenario.ProbeHTTPS:
		err = p.get(ctx, c, "/", p.timeoutFor(c), &r)
	case scenario.ProbeTLSHold:
		err = p.get(ctx, c, "/slow?ms="+strconv.Itoa(holdMillis), p.t.filter, &r)
	case scenario.ProbeDownload:
		err = p.download(ctx, c, &r)
	case scenario.ProbeUpload:
		err = p.upload(ctx, c, &r)
	case scenario.ProbeDNS:
		err = p.dns(ctx, c, &r)
	default:
		err = fmt.Errorf("%w: %s", errUnknownCk, c.Probe)
	}

	r.DurationMS = millis(time.Since(start))

	if err != nil {
		r.Outcome = classify(err)
		r.Error = err.Error()
	} else if r.Outcome == "" {
		r.Outcome = scenario.OK
	}

	return r
}

func (p *prober) timeoutFor(c scenario.Check) time.Duration {
	if c.Filter {
		return p.t.filter
	}

	return p.t.request
}

// classify turns an error into the outcome a person reads.
func classify(err error) scenario.Outcome {
	var netErr net.Error

	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return scenario.Timeout
	case errors.Is(err, syscall.ECONNRESET):
		return scenario.Reset
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return scenario.EOF
	default:
		return scenario.Failed
	}
}

func millis(d time.Duration) float64 {
	return float64(d.Microseconds()) / msPerSecond
}

func (p *prober) echo(ctx context.Context, c scenario.Check, r *report.Check) error {
	ctx, cancel := context.WithTimeout(ctx, p.t.filter)
	defer cancel()

	start := time.Now()

	conn, err := p.dial(ctx, c.Target)
	if err != nil {
		return err
	}

	defer func() { _ = conn.Close() }()

	r.ConnectMS = millis(time.Since(start))

	dl, _ := ctx.Deadline()
	_ = conn.SetDeadline(dl)

	// Random bytes, so the fully-encrypted rule has something to judge.
	out := make([]byte, echoBytes)
	_, _ = rand.Read(out)

	_, err = conn.Write(out)
	if err != nil {
		return fmt.Errorf("probe: echo: %w", err)
	}

	in := make([]byte, echoBytes)

	_, err = io.ReadFull(conn, in)
	if err != nil {
		return fmt.Errorf("probe: echo: %w", err)
	}

	r.TTFBMS = millis(time.Since(start))

	if string(in) != string(out) {
		return ErrMismatch
	}

	return nil
}

func (p *prober) client(c scenario.Check, connected *time.Duration, start time.Time) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			conn, err := p.dial(ctx, c.Target)
			*connected = time.Since(start)

			return conn, err
		},
		TLSClientConfig:   &tls.Config{ServerName: c.ServerName, RootCAs: p.pool, MinVersion: tls.VersionTLS12},
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}}
}

func (p *prober) url(c scenario.Check, path string) string {
	return "https://" + c.ServerName + path
}

// get fetches path and reads the whole answer.
func (p *prober) get(ctx context.Context, c scenario.Check, path string, timeout time.Duration, r *report.Check) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()

	var connected time.Duration

	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotFirstResponseByte: func() { r.TTFBMS = millis(time.Since(start)) },
	})

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url(c, path), nil)
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}

	resp, err := p.client(c, &connected, start).Do(req)
	r.ConnectMS = millis(connected)

	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	n, err := io.Copy(io.Discard, resp.Body)
	r.Bytes = n

	if err != nil {
		return fmt.Errorf("probe: body: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s", ErrStatus, resp.Status)
	}

	return nil
}

// stallMeter counts gaps between reads or writes of a transfer.
type stallMeter struct {
	last   time.Time
	stalls int
	total  time.Duration
}

func (s *stallMeter) tick(now time.Time) {
	if !s.last.IsZero() {
		if gap := now.Sub(s.last); gap > report.StallGap {
			s.stalls++
			s.total += gap
		}
	}

	s.last = now
}

func (p *prober) download(ctx context.Context, c scenario.Check, r *report.Check) error {
	ctx, cancel := context.WithTimeout(ctx, p.t.transfer)
	defer cancel()

	start := time.Now()

	var connected time.Duration

	path := "/blob?bytes=" + strconv.FormatInt(c.Bytes, 10)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url(c, path), nil)
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}

	resp, err := p.client(c, &connected, start).Do(req)
	r.ConnectMS = millis(connected)

	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	first := time.Now()
	r.TTFBMS = millis(first.Sub(start))

	var (
		meter stallMeter
		total int64
	)

	buf := make([]byte, readChunk)
	stop := first.Add(transferWindow)

	for time.Now().Before(stop) {
		n, err := resp.Body.Read(buf)
		total += int64(n)

		meter.tick(time.Now())

		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			fill(r, total, time.Since(first), meter)

			return fmt.Errorf("probe: download: %w", err)
		}
	}

	fill(r, total, time.Since(first), meter)

	return nil
}

func fill(r *report.Check, n int64, d time.Duration, m stallMeter) {
	r.Bytes = n
	r.Stalls = m.stalls
	r.StallMS = millis(m.total)

	if d > 0 {
		r.Mbps = float64(n) * bitsPerByte / d.Seconds() / mega
	}
}

// timedBody is an upload body that ends after n bytes or at a deadline.
type timedBody struct {
	left  int64
	stop  time.Time
	sent  int64
	meter *stallMeter
}

func (b *timedBody) Read(p []byte) (int, error) {
	now := time.Now()
	b.meter.tick(now)

	if b.left <= 0 || now.After(b.stop) {
		return 0, io.EOF
	}

	n := int(min(int64(len(p)), b.left))
	_, _ = rand.Read(p[:n])
	b.left -= int64(n)
	b.sent += int64(n)

	return n, nil
}

func (p *prober) upload(ctx context.Context, c scenario.Check, r *report.Check) error {
	ctx, cancel := context.WithTimeout(ctx, p.t.transfer)
	defer cancel()

	start := time.Now()
	meter := &stallMeter{last: time.Time{}, stalls: 0, total: 0}
	body := &timedBody{left: c.Bytes, stop: start.Add(transferWindow), sent: 0, meter: meter}

	var connected time.Duration

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.url(c, "/sink"), body)
	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}

	resp, err := p.client(c, &connected, start).Do(req)
	r.ConnectMS = millis(connected)

	elapsed := time.Since(start) - connected
	fill(r, body.sent, elapsed, *meter)

	if err != nil {
		return fmt.Errorf("probe: %w", err)
	}

	defer func() { _ = resp.Body.Close() }()

	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s", ErrStatus, resp.Status)
	}

	return nil
}

func (p *prober) dns(ctx context.Context, c scenario.Check, r *report.Check) error {
	ctx, cancel := context.WithTimeout(ctx, dnsTimeout)
	defer cancel()

	name, err := dnsmessage.NewName(c.ServerName + ".")
	if err != nil {
		return fmt.Errorf("probe: dns: %w", err)
	}

	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1, RecursionDesired: true})
	q := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}

	err = errors.Join(b.StartQuestions(), b.Question(q))
	if err != nil {
		return fmt.Errorf("probe: dns: %w", err)
	}

	query, err := b.Finish()
	if err != nil {
		return fmt.Errorf("probe: dns: %w", err)
	}

	var d net.Dialer

	conn, err := d.DialContext(ctx, "udp4", c.Target.String())
	if err != nil {
		return fmt.Errorf("probe: dns: %w", err)
	}

	defer func() { _ = conn.Close() }()

	dl, _ := ctx.Deadline()
	_ = conn.SetDeadline(dl)

	start := time.Now()

	_, err = conn.Write(query)
	if err != nil {
		return fmt.Errorf("probe: dns: %w", err)
	}

	buf := make([]byte, 512) //nolint:mnd // a plain DNS message

	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("probe: dns: %w", err)
	}

	r.TTFBMS = millis(time.Since(start))

	addr, err := firstA(buf[:n])
	if err != nil {
		return err
	}

	r.Error = "answer " + addr.String()
	if p.cfg.Sinkhole.Contains(addr) {
		r.Outcome = scenario.Forged
	}

	return nil
}

func firstA(msg []byte) (netip.Addr, error) {
	var parser dnsmessage.Parser

	_, err := parser.Start(msg)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("probe: dns: %w", err)
	}

	err = parser.SkipAllQuestions()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("probe: dns: %w", err)
	}

	answers, err := parser.AllAnswers()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("probe: dns: %w", err)
	}

	for _, a := range answers {
		if rec, ok := a.Body.(*dnsmessage.AResource); ok {
			return netip.AddrFrom4(rec.A), nil
		}
	}

	return netip.Addr{}, ErrNoAnswer
}

// watch fetches the target's /204 once per interval for the duration.
func (p *prober) watch(ctx context.Context, w Watch) []WatchSample {
	c := scenario.Check{
		Name: "watch", Probe: scenario.ProbeHTTPS, Target: w.Target, ServerName: "", Bytes: 0, Filter: false,
	}
	url := "http://" + w.Target.String() + "/204"
	end := time.Now().Add(w.Duration)

	var out []WatchSample

	for time.Now().Before(end) {
		start := time.Now()
		ok := p.watchOnce(ctx, c, url, start)
		out = append(out, WatchSample{UnixMS: start.UnixMilli(), OK: ok, MS: millis(time.Since(start))})

		if wait := w.Interval - time.Since(start); wait > 0 {
			time.Sleep(wait)
		}
	}

	return out
}

func (p *prober) watchOnce(ctx context.Context, c scenario.Check, url string, start time.Time) bool {
	ctx, cancel := context.WithTimeout(ctx, watchTimeout)
	defer cancel()

	var connected time.Duration

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}

	resp, err := p.client(c, &connected, start).Do(req)
	if err != nil {
		return false
	}

	_ = resp.Body.Close()

	return resp.StatusCode == http.StatusNoContent
}
