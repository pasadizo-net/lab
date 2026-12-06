package tlsinfo_test

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/pasadizo-net/lab/internal/domain/tlsinfo"
)

// blockedName is the name curl asked for in the fixture.
const blockedName = "blocked.example"

// The fixture is the first flight curl 8.23 (OpenSSL 4.1) sent to
// https://blocked.example/, captured on loopback: one TLS record of 1602
// bytes holding the whole ClientHello, with an X25519MLKEM768 key share.
func fixture(t *testing.T) []byte {
	t.Helper()

	b, err := os.ReadFile("testdata/curl-clienthello.bin")
	if err != nil {
		t.Fatal(err)
	}

	return b
}

func TestFromStreamWhole(t *testing.T) {
	t.Parallel()

	h, err := tlsinfo.FromStream(fixture(t))
	if err != nil {
		t.Fatalf("FromStream: %v", err)
	}

	if h.ServerName != blockedName {
		t.Fatalf("server name %q", h.ServerName)
	}

	if !strings.HasPrefix(h.JA4, "t13d") {
		t.Fatalf("JA4 %q", h.JA4)
	}
}

// TestFromStreamSegments feeds the hello as the filter sees it when the
// client splits it over TCP segments: every prefix but the whole is
// incomplete, and the whole yields the name.
func TestFromStreamSegments(t *testing.T) {
	t.Parallel()

	stream := fixture(t)
	for _, cut := range []int{1, 2, 5, 6, 100, 517, 1448, len(stream) - 1} {
		_, err := tlsinfo.FromStream(stream[:cut])
		if !errors.Is(err, tlsinfo.ErrIncomplete) {
			t.Fatalf("prefix %d: got %v, want ErrIncomplete", cut, err)
		}
	}

	h, err := tlsinfo.FromStream(stream)
	if err != nil || h.ServerName != blockedName {
		t.Fatalf("whole stream: %+v %v", h, err)
	}
}

// TestFromStreamSplitRecords re-frames the hello into three TLS records, as
// a client that fragments its hello at the record layer does.
func TestFromStreamSplitRecords(t *testing.T) {
	t.Parallel()

	stream := fixture(t)
	message := stream[5:]

	var reframed []byte

	for _, part := range [][]byte{message[:40], message[40:700], message[700:]} {
		reframed = append(reframed, 0x16, 0x03, 0x01, byte(len(part)>>8), byte(len(part)))
		reframed = append(reframed, part...)
	}

	_, err := tlsinfo.FromStream(reframed[:60])
	if !errors.Is(err, tlsinfo.ErrIncomplete) {
		t.Fatalf("first record only: %v", err)
	}

	h, err := tlsinfo.FromStream(reframed)
	if err != nil || h.ServerName != blockedName {
		t.Fatalf("reframed: %+v %v", h, err)
	}
}

func TestNotTLS(t *testing.T) {
	t.Parallel()

	_, err := tlsinfo.FromStream([]byte("GET / HTTP/1.1\r\n"))
	if !errors.Is(err, tlsinfo.ErrNotTLS) {
		t.Fatalf("HTTP: %v", err)
	}

	if tlsinfo.LooksLikeTLS([]byte{0x17, 0x03, 0x03}) {
		t.Fatal("application data record taken for a handshake")
	}
}

func TestMessageLength(t *testing.T) {
	t.Parallel()

	msg := fixture(t)[5:]

	n, ok := tlsinfo.MessageLength(msg)
	if !ok || n != len(msg) {
		t.Fatalf("length %d %t, want %d", n, ok, len(msg))
	}

	if _, ok := tlsinfo.MessageLength(msg[:3]); ok {
		t.Fatal("length from three bytes")
	}
}

func TestServerNameMalformed(t *testing.T) {
	t.Parallel()

	_, err := tlsinfo.ServerName([]byte{1, 0, 0, 9, 3})
	if !errors.Is(err, tlsinfo.ErrMalformed) {
		t.Fatalf("got %v", err)
	}
}
