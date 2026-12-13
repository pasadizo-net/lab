package profile_test

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pasadizo-net/lab/internal/domain/profile"
)

// builtin reads the profiles the binary embeds.
func builtin(name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "configs", "profiles", name+".toml"))
	if err != nil {
		return nil, fmt.Errorf("reading profile %s: %w", name, err)
	}

	return b, nil
}

func mapSource(m map[string]string) profile.Source {
	return func(name string) ([]byte, error) {
		s, ok := m[name]
		if !ok {
			return nil, os.ErrNotExist
		}

		return []byte(s), nil
	}
}

func TestBuiltinProfilesLoad(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(filepath.Join("..", "..", "..", "configs", "profiles", "*.toml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no profiles: %v", err)
	}

	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".toml")
		_, err := profile.Load(name, builtin)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestZitelLine(t *testing.T) {
	t.Parallel()

	p, err := profile.Load("zitel", builtin)
	if err != nil {
		t.Fatal(err)
	}

	if p.Line.RTT.D() != 83*time.Millisecond {
		t.Fatalf("rtt %s", p.Line.RTT.D())
	}

	if loss := p.Line.Loss.MeanLoss(); loss < 0.03 || loss > 0.06 {
		t.Fatalf("mean loss %.4f outside 3-6 %%", loss)
	}

	if burst := p.Line.Loss.MeanBurst(); burst < 2 {
		t.Fatalf("mean burst %.1f packets: loss is not bursty", burst)
	}

	if p.Line.Policer.UpMbit != 200 || p.Line.Policer.DownMbit != 200 {
		t.Fatalf("policer %+v", p.Line.Policer)
	}
}

func TestEveningIsWorse(t *testing.T) {
	t.Parallel()

	day, err := profile.Load("zitel", builtin)
	if err != nil {
		t.Fatal(err)
	}

	evening, err := profile.Load("zitel-evening", builtin)
	if err != nil {
		t.Fatal(err)
	}

	if evening.Line.Loss.MeanLoss() <= day.Line.Loss.MeanLoss() {
		t.Fatal("evening loss not higher")
	}

	if evening.Line.Policer.DownMbit >= day.Line.Policer.DownMbit {
		t.Fatal("evening policer not lower")
	}

	// The burst size is inherited from zitel.
	if evening.Line.Policer.BurstKB != day.Line.Policer.BurstKB {
		t.Fatal("burst not inherited")
	}
}

func TestExtendsKeepsParentRules(t *testing.T) {
	t.Parallel()

	p, err := profile.Load("sni-filter", builtin)
	if err != nil {
		t.Fatal(err)
	}

	if p.Line.RTT.D() != 83*time.Millisecond || len(p.SNI.Block) == 0 || p.SNI.GreyPackets != 6 {
		t.Fatalf("unexpected profile %+v", p)
	}

	if p.Name != "sni-filter" {
		t.Fatalf("name %q", p.Name)
	}
}

// TestUDPCut checks that udp-cut keeps the line and the UDP rule of
// quic-blocked and adds the home router.
func TestUDPCut(t *testing.T) {
	t.Parallel()

	p, err := profile.Load("udp-cut", builtin)
	if err != nil {
		t.Fatal(err)
	}

	if p.UDP.Mode != profile.UDPDrop || len(p.UDP.AllowedPorts) != 1 || p.UDP.AllowedPorts[0] != 53 {
		t.Fatalf("udp rule %+v", p.UDP)
	}

	if p.Line.RTT.D() != 83*time.Millisecond || !p.Line.Loss.Enabled() {
		t.Fatalf("line %+v", p.Line)
	}

	if !p.Router.Masquerade || !p.Router.DropInvalid {
		t.Fatalf("router %+v", p.Router)
	}

	q, err := profile.Load("quic-blocked", builtin)
	if err != nil {
		t.Fatal(err)
	}

	if q.Router.Masquerade || q.Router.DropInvalid {
		t.Fatalf("quic-blocked has a router: %+v", q.Router)
	}
}

func TestDNSNamesDefaultToBlockList(t *testing.T) {
	t.Parallel()

	p, err := profile.Load("dns-forge", builtin)
	if err != nil {
		t.Fatal(err)
	}

	if got := p.DNS.ForgedNames(p.SNI); len(got) != 1 || got[0] != "blocked.example" {
		t.Fatalf("forged names %v", got)
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	t.Parallel()

	_, err := profile.Load("x", mapSource(map[string]string{"x": "[line]\nrtt = \"10ms\"\ndelay = \"5ms\"\n"}))
	if !errors.Is(err, profile.ErrInvalid) {
		t.Fatalf("got %v", err)
	}
}

func TestExtendsLoop(t *testing.T) {
	t.Parallel()

	_, err := profile.Load("a", mapSource(map[string]string{"a": `extends = "b"`, "b": `extends = "a"`}))
	if !errors.Is(err, profile.ErrExtendsLoop) {
		t.Fatalf("got %v", err)
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()

	src := mapSource(map[string]string{
		"loss":  "[line.loss]\np = 1.5\n",
		"udp":   "[udp]\nmode = \"maybe\"\n",
		"allow": "[allowlist]\nenabled = true\n",
	})

	for _, name := range []string{"loss", "udp", "allow"} {
		_, err := profile.Load(name, src)
		if !errors.Is(err, profile.ErrInvalid) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}
