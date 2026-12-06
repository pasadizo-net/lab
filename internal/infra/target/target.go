// Package target serves what the probe measures, in the server namespace:
// HTTP and HTTPS (a small page, a 204, a large download, an upload sink and a
// slow answer), a TCP echo, and the lab's DNS resolver.
package target

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/pasadizo-net/lab/internal/domain/dnsforge"
)

const (
	httpPort  = ":80"
	httpsPort = ":443"
	echoPort  = ":7"
	dnsPort   = 53
	// maxBlob bounds a download so a mistaken request cannot fill memory or
	// run for long.
	maxBlob      = 64 << 20
	maxSlow      = 5 * time.Second
	chunk        = 32 << 10
	readTimeout  = 30 * time.Second
	headerTimout = 5 * time.Second
	maxDNS       = 512
	page         = "Pasadizo Lab target\n"
)

// Config sets up the targets.
type Config struct {
	CertPath string `json:"cert_path"`
	KeyPath  string `json:"key_path"`
	// Resolver is the address of the lab's DNS resolver, Names its table.
	Resolver netip.Addr            `json:"resolver"`
	Names    map[string]netip.Addr `json:"names"`
}

// Run serves until ctx ends; it prints "ready" once every listener is bound.
func Run(ctx context.Context, cfg Config) error {
	cert, err := tls.LoadX509KeyPair(cfg.CertPath, cfg.KeyPath)
	if err != nil {
		return fmt.Errorf("target: certificate: %w", err)
	}

	var lc net.ListenConfig

	httpLn, err := lc.Listen(ctx, "tcp4", httpPort)
	if err != nil {
		return fmt.Errorf("target: %w", err)
	}

	tlsLn, err := lc.Listen(ctx, "tcp4", httpsPort)
	if err != nil {
		return fmt.Errorf("target: %w", err)
	}

	echoLn, err := lc.Listen(ctx, "tcp4", echoPort)
	if err != nil {
		return fmt.Errorf("target: %w", err)
	}

	dnsConn, err := lc.ListenPacket(ctx, "udp4", netip.AddrPortFrom(cfg.Resolver, dnsPort).String())
	if err != nil {
		return fmt.Errorf("target: %w", err)
	}

	srv := &http.Server{
		Handler:           handler(),
		ReadHeaderTimeout: headerTimout,
		ReadTimeout:       readTimeout,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
	}

	var wg sync.WaitGroup

	wg.Go(func() { _ = srv.Serve(httpLn) })
	wg.Go(func() { _ = srv.ServeTLS(tlsLn, "", "") })
	wg.Go(func() { echo(echoLn) })
	wg.Go(func() { resolve(dnsConn, cfg.Names) })

	_, _ = fmt.Fprintln(os.Stdout, "ready")

	<-ctx.Done()

	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
	defer cancel()

	_ = srv.Shutdown(shutdown)
	_ = echoLn.Close()
	_ = dnsConn.Close()

	wg.Wait()

	return nil
}

func handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, page)
	})
	mux.HandleFunc("GET /204", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /blob", blob)
	mux.HandleFunc("POST /sink", func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		_, _ = io.WriteString(w, strconv.FormatInt(n, 10))
	})
	mux.HandleFunc("GET /slow", func(w http.ResponseWriter, r *http.Request) {
		ms, _ := strconv.Atoi(r.URL.Query().Get("ms"))
		wait := min(time.Duration(ms)*time.Millisecond, maxSlow)

		select {
		case <-time.After(wait):
			_, _ = io.WriteString(w, page)
		case <-r.Context().Done():
		}
	})

	return mux
}

// blob streams bytes that do not compress, so no layer on the path can make
// the download cheaper than it is.
func blob(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
	if err != nil || n <= 0 || n > maxBlob {
		http.Error(w, "bytes must be between 1 and 64 MiB", http.StatusBadRequest)

		return
	}

	w.Header().Set("Content-Length", strconv.FormatInt(n, 10))
	w.Header().Set("Content-Type", "application/octet-stream")

	//nolint:gosec // filler bytes, not secrets
	src := rand.New(rand.NewPCG(uint64(n), uint64(time.Now().UnixNano())))
	buf := make([]byte, chunk)

	for n > 0 {
		for i := 0; i+8 <= len(buf); i += 8 {
			binary.LittleEndian.PutUint64(buf[i:], src.Uint64())
		}

		part := buf[:min(int64(len(buf)), n)]

		_, err := w.Write(part)
		if err != nil {
			return
		}

		n -= int64(len(part))
	}
}

func echo(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}

		go func() {
			defer func() { _ = c.Close() }()

			_ = c.SetDeadline(time.Now().Add(readTimeout))
			_, _ = io.Copy(c, c)
		}()
	}
}

func resolve(conn net.PacketConn, names map[string]netip.Addr) {
	buf := make([]byte, maxDNS)

	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				slog.Warn("dns", "err", err)
			}

			return
		}

		q, err := dnsforge.Parse(buf[:n])
		if err != nil {
			continue
		}

		answer, err := dnsforge.Answer(buf[:n], names[canonical(q.Name)])
		if err != nil {
			continue
		}

		_, _ = conn.WriteTo(answer, from)
	}
}

func canonical(name string) string {
	if name != "" && name[len(name)-1] == '.' {
		return name[:len(name)-1]
	}

	return name
}
