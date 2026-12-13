package netplan_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pasadizo-net/lab/internal/domain/netplan"
	"github.com/pasadizo-net/lab/internal/domain/profile"
)

func zitel(t *testing.T) profile.Profile {
	t.Helper()

	p, err := profile.Load("zitel", func(n string) ([]byte, error) {
		return os.ReadFile("../../../configs/profiles/" + n + ".toml")
	})
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func lines(cmds []netplan.Command) []string {
	out := make([]string, len(cmds))
	for i, c := range cmds {
		out[i] = c.String()
	}

	return out
}

func TestSetupZitel(t *testing.T) {
	t.Parallel()

	plan := netplan.Default()
	got := lines(plan.Setup(zitel(t)))

	want := []string{
		"ip netns add pzlab-client",
		"ip link add c0 netns pzlab-client type veth peer name fc netns pzlab-filter",
		"ip netns exec pzlab-filter ethtool -K fs tso off gso off gro off",
		"ip netns exec pzlab-server ip addr add 198.18.1.1/32 dev lo",
		"ip netns exec pzlab-filter tc qdisc add dev fs root netem limit 10000 delay 41.5ms " +
			"loss gemodel 1.59% 30% 70% 0.5%",
		"ip netns exec pzlab-server tc qdisc add dev s0 root netem limit 10000 delay 41.5ms " +
			"loss gemodel 1.59% 30% 70% 0.5%",
		"ip netns exec pzlab-filter tc filter add dev fc ingress matchall action police rate 200mbit burst 256k drop",
		"ip netns exec pzlab-filter tc filter add dev fc egress matchall action police rate 200mbit burst 256k drop",
		"ip netns exec pzlab-filter ip route add blackhole 10.10.34.0/24",
		"ip netns exec pzlab-filter nft -f - <<EOF ... EOF",
	}

	for _, w := range want {
		if !slices.Contains(got, w) {
			t.Errorf("missing %q", w)
		}
	}

	// Every command runs in a lab namespace or creates one: nothing touches
	// the namespace the lab was started in but `ip netns` and `ip link add`
	// with a target namespace.
	for _, c := range plan.Setup(zitel(t)) {
		if c.NS != "" {
			continue
		}

		s := strings.Join(c.Argv, " ")
		if !strings.HasPrefix(s, "ip netns add ") && !strings.Contains(s, " netns pzlab-") {
			t.Errorf("command outside the lab namespaces: %s", s)
		}
	}
}

func TestCleanLineHasNoQdisc(t *testing.T) {
	t.Parallel()

	clean := profile.Defaults()
	if got := netplan.Default().Line(clean); len(got) != 0 {
		t.Fatalf("clean line commands: %v", lines(got))
	}
}

func TestRuleset(t *testing.T) {
	t.Parallel()

	r := netplan.Default().Ruleset(profile.Defaults())
	for _, w := range []string{
		"ct state invalid counter name invalid\n",
		"ct mark 0x2 drop",
		"ct mark 0x1 accept",
		`ct mark 0x3 iifname "fs" accept`,
		"elements = { 198.18.1.1, ",
		"ip saddr 10.79.1.2 ip daddr != @endpoints ct state new counter name leaked",
		"queue num 0 bypass",
	} {
		if !strings.Contains(r, w) {
			t.Errorf("ruleset lacks %q:\n%s", w, r)
		}
	}
}

// TestRulesetRouter checks the home router of a profile: the masquerade and
// the drop of what connection tracking finds invalid.
func TestRulesetRouter(t *testing.T) {
	t.Parallel()

	plain := netplan.Default().Ruleset(profile.Defaults())
	if strings.Contains(plain, "masquerade") || strings.Contains(plain, "invalid drop") {
		t.Errorf("a profile without a router NATs or drops:\n%s", plain)
	}

	prof := profile.Defaults()
	prof.Router = profile.Router{Masquerade: true, DropInvalid: true}

	r := netplan.Default().Ruleset(prof)
	for _, w := range []string{
		"ct state invalid counter name invalid drop",
		"type nat hook postrouting priority srcnat",
		`ip saddr 10.79.1.2 oifname "fs" masquerade`,
	} {
		if !strings.Contains(r, w) {
			t.Errorf("ruleset lacks %q:\n%s", w, r)
		}
	}
}

func TestNamesResolveToServerAddrs(t *testing.T) {
	t.Parallel()

	plan := netplan.Default()
	for name, addr := range plan.Names() {
		if !slices.Contains(plan.ServerAddrs(), addr) {
			t.Errorf("%s resolves to %s, which the server namespace does not hold", name, addr)
		}

		if !plan.Internet.Contains(addr) {
			t.Errorf("%s resolves outside the routed range", name)
		}
	}
}

func TestICMPOnlyRules(t *testing.T) {
	t.Parallel()

	plan := netplan.Default()
	if got := plan.ICMPOnly(zitel(t)); len(got) != 0 {
		t.Fatalf("zitel has icmp_only rules: %v", lines(got))
	}

	prof := zitel(t)
	prof.ICMPOnly.Enabled = true
	got := lines(plan.Setup(prof))

	for _, w := range []string{
		"ip netns exec pzlab-filter nft add rule inet pzlab forward meta l4proto != { tcp, udp, icmp } counter drop",
		"ip netns exec pzlab-filter nft add rule inet pzlab forward iifname fs meta l4proto icmp " +
			"limit rate over 50000/second burst 5000 packets counter drop",
	} {
		if !slices.Contains(got, w) {
			t.Errorf("missing %q in %v", w, got)
		}
	}
}
