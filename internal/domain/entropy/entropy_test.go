package entropy_test

import (
	"crypto/sha256"
	"testing"

	"github.com/pasadizo-net/lab/internal/domain/entropy"
)

// random returns n bytes that look random: chained SHA-256 of a seed.
func random(n int) []byte {
	var out []byte

	block := sha256.Sum256([]byte("pasadizo-lab"))
	for len(out) < n {
		out = append(out, block[:]...)
		block = sha256.Sum256(block[:])
	}

	return out[:n]
}

func TestExempt(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		payload []byte
		want    entropy.Reason
	}{
		{"random", random(512), entropy.NotExempt},
		{"zeros", make([]byte, 64), entropy.ExPopcount},
		{"http", []byte("GET / HTTP/1.1\r\nHost: example\r\n\r\n"), entropy.ExPopcount},
		{"prefix", append([]byte("k9#Lq2"), random(300)...), entropy.ExPrefix},
		{"tls", append([]byte{0x16, 0x03, 0x01}, random(200)...), entropy.ExProtocol},
		{"empty", nil, entropy.ExEmpty},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			if got := entropy.Exempt(c.payload); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestPrintableRun(t *testing.T) {
	t.Parallel()

	p := random(256)
	copy(p[100:], "abcdefghijklmnopqrstuvwxyz")
	// Keep the first six bytes from being printable.
	p[0] = 0x01

	if got := entropy.Exempt(p); got != entropy.ExRun {
		t.Fatalf("got %q, want %q", got, entropy.ExRun)
	}
}
