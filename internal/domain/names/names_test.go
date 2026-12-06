package names_test

import (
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
