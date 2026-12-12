package names_test

import (
	"encoding/base32"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/pasadizo-net/lab/internal/domain/names"
)

func TestMatch(t *testing.T) {
	t.Parallel()

	list := []string{"blocked.example", ".suffix-only.example"}
	cases := map[string]bool{
		"blocked.example":          true,
		"BLOCKED.example.":         true,
		"www.blocked.example":      true,
		"notblocked.example":       false,
		"suffix-only.example":      false,
		"a.suffix-only.example":    true,
		"":                         false,
		"www.allowed.example":      false,
		"blocked.example.evil.com": false,
	}

	for name, want := range cases {
		if got := names.Match(name, list); got != want {
			t.Errorf("Match(%q) = %t, want %t", name, got, want)
		}
	}
}

// tunnelName encodes payload as dnstt does: base32 without padding, in labels
// of at most 63 characters, under the tunnel's zone.
func tunnelName(enc *base32.Encoding, payload []byte) string {
	text := strings.ToLower(enc.EncodeToString(payload))

	var labels []string

	for len(text) > 63 {
		labels = append(labels, text[:63])
		text = text[63:]
	}

	return strings.Join(append(labels, text, "t.lab.example"), ".")
}

func TestLooksBase32(t *testing.T) {
	t.Parallel()

	std := base32.StdEncoding.WithPadding(base32.NoPadding)
	custom := base32.NewEncoding("v9u8t0s1rqponmlkjihgfedcba765432").WithPadding(base32.NoPadding)
	src := rand.New(rand.NewChaCha8([32]byte{1}))

	for i := range 200 {
		payload := make([]byte, 120)
		for j := range payload {
			payload[j] = byte(src.Uint32())
		}

		if name := tunnelName(std, payload); !names.LooksBase32(name) {
			t.Errorf("base32 name %d not caught: %s", i, name)
		}

		if name := tunnelName(custom, payload); names.LooksBase32(name) {
			t.Errorf("custom-alphabet name %d caught: %s", i, name)
		}
	}

	for _, name := range []string{
		"www.google.com", "", "t.lab.example", "_dmarc.mail.example.com",
		"a-very-long-hostname-with-dashes.example.com", "verylonghostnameforaservice.example.com.",
	} {
		if strings.Contains(name, "verylong") {
			// A long label of letters only looks like base32; the rule
			// counts queries, so one such name is not enough to cut a flow.
			if !names.LooksBase32(name) {
				t.Errorf("LooksBase32(%q) = false, want true", name)
			}

			continue
		}

		if names.LooksBase32(name) {
			t.Errorf("LooksBase32(%q) = true, want false", name)
		}
	}
}
