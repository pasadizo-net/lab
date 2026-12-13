package scenario_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/pasadizo-net/lab/internal/domain/netplan"
	"github.com/pasadizo-net/lab/internal/domain/profile"
	"github.com/pasadizo-net/lab/internal/domain/scenario"
)

const (
	echoCheck  = "echo"
	httpsCheck = "https"
	sniBlocked = "sni-blocked"
	dnsForged  = "dns-forged"
	greyOK     = "sni-grey-allowed"
	testURL    = "http://198.18.2.1/204"
)

func load(t *testing.T, name string) profile.Profile {
	t.Helper()

	p, err := profile.Load(name, func(n string) ([]byte, error) {
		return os.ReadFile("../../../configs/profiles/" + n + ".toml")
	})
	if err != nil {
		t.Fatal(err)
	}

	return p
}

func expectations(t *testing.T, prof string, kind scenario.Kind) map[string]scenario.Outcome {
	t.Helper()

	p := load(t, prof)
	out := map[string]scenario.Outcome{}

	for _, c := range scenario.Checks(netplan.Default(), kind) {
		out[c.Name] = scenario.Expect(p, kind, c)
	}

	return out
}

func TestExpectDirect(t *testing.T) {
	t.Parallel()

	cases := map[string]map[string]scenario.Outcome{
		"zitel": {httpsCheck: scenario.OK, sniBlocked: scenario.OK, "sni-grey": scenario.OK, dnsForged: scenario.OK},
		"sni-filter": {
			sniBlocked: scenario.Timeout, "sni-grey": scenario.Timeout,
			greyOK: scenario.OK, httpsCheck: scenario.OK,
		},
		"reality-mismatch": {"sni-mismatch": scenario.EOF, httpsCheck: scenario.OK},
		"dns-forge":        {dnsForged: scenario.Forged},
		"fully-encrypted":  {echoCheck: scenario.Timeout, httpsCheck: scenario.OK},
		"dns-only": {
			echoCheck: scenario.Timeout, httpsCheck: scenario.Timeout, sniBlocked: scenario.Timeout,
			greyOK: scenario.Timeout, dnsForged: scenario.OK,
		},
		"icmp-only": {
			echoCheck: scenario.OK, httpsCheck: scenario.Timeout, sniBlocked: scenario.Timeout,
			"download": scenario.Timeout, dnsForged: scenario.OK,
		},
		"shutdown-allowlist": {
			echoCheck: scenario.Timeout, httpsCheck: scenario.OK, sniBlocked: scenario.Timeout,
			greyOK: scenario.OK, dnsForged: scenario.OK,
		},
	}

	for prof, want := range cases {
		got := expectations(t, prof, scenario.Direct)
		for check, outcome := range want {
			if got[check] != outcome {
				t.Errorf("%s/%s: expect %s, want %s", prof, check, got[check], outcome)
			}
		}
	}
}

func TestExpectTunnelAlwaysOK(t *testing.T) {
	t.Parallel()

	for check, outcome := range expectations(t, "zitel-filtered", scenario.Tunnel) {
		if outcome != scenario.OK {
			t.Errorf("%s: %s", check, outcome)
		}
	}

	if _, ok := expectations(t, "zitel", scenario.Tunnel)[dnsForged]; ok {
		t.Error("DNS check in a tunnel scenario")
	}
}

func TestBuiltinTemplatesRender(t *testing.T) {
	t.Parallel()

	a := scenario.Assets{
		Exits: netplan.Default().Exits, Port: 8443, Password: "p", ObfsPassword: "o",
		ServerName: "exit.lab.example", CertPath: "/run/c.pem", KeyPath: "/run/k.pem", CAPath: "/run/ca.pem",
		ECHConfigPath: "/run/ech.pem", ECHKeyPath: "/run/echkey.pem", MixedPort: 2080, TestURL: testURL,
		Resolver: netplan.Default().Resolver, Zone: "t.lab.example",
		DNSPrivateKey: strings.Repeat("11", 32), DNSPublicKey: strings.Repeat("22", 32),
	}

	for _, s := range scenario.Builtin() {
		if s.Template == "" {
			continue
		}

		for _, side := range []string{"server", "client"} {
			raw, err := os.ReadFile("../../../configs/scenarios/" + s.Template + "/" + side + ".json")
			if err != nil {
				t.Fatalf("%s: %v", s.Name, err)
			}

			out, err := scenario.Render(s.Name, raw, a)
			if err != nil {
				t.Fatalf("%s/%s: %v", s.Name, side, err)
			}

			// A DNS tunnel client reaches exit 1 through the resolver.
			want := "198.18.1.1"
			if s.ViaResolver && side == "client" {
				want = "198.18.2.53"
			}

			if !strings.Contains(string(out), want) {
				t.Errorf("%s/%s does not use %s", s.Name, side, want)
			}
		}
	}
}

func TestFind(t *testing.T) {
	t.Parallel()

	s, err := scenario.Find("group-failover")
	if err != nil || !s.Cuts() {
		t.Fatalf("%+v %v", s, err)
	}

	_, err = scenario.Find("nope")
	if err == nil {
		t.Fatal("unknown scenario found")
	}
}

func house(t *testing.T) []byte {
	t.Helper()

	raw, err := os.ReadFile("testdata/house.json")
	if err != nil {
		t.Fatal(err)
	}

	return raw
}

func TestPlanHouse(t *testing.T) {
	t.Parallel()

	plan, err := scenario.PlanHouse(house(t), netplan.Default().Exits)
	if err != nil {
		t.Fatal(err)
	}

	tags := make([]string, 0, len(plan.Exits))
	for _, e := range plan.Exits {
		tags = append(tags, e.Tag)
	}

	if !slices.Equal(tags, []string{"hy2-a", "anytls-a", "anytls-b"}) {
		t.Fatalf("exits %v", tags)
	}

	// Two outbounds on one server share a lab address.
	if plan.Exits[0].Lab != plan.Exits[1].Lab || plan.Exits[2].Lab == plan.Exits[0].Lab {
		t.Fatalf("lab addresses %v %v %v", plan.Exits[0].Lab, plan.Exits[1].Lab, plan.Exits[2].Lab)
	}

	for _, s := range []string{"reality-c", "lte", "starlink"} {
		if !slices.Contains(plan.Stubbed, s) {
			t.Errorf("%s not stubbed: %v", s, plan.Stubbed)
		}
	}

	if got := plan.ECHNames(); !slices.Equal(got, []string{"exit.example.net"}) {
		t.Fatalf("ECH names %v", got)
	}

	_, err = scenario.PlanHouse(house(t), netplan.Default().Exits[:1])
	if err == nil {
		t.Fatal("two servers fit in one exit address")
	}
}

// rewrite runs the house rewrite on the fixture.
func rewrite(t *testing.T) (string, []byte) {
	t.Helper()

	raw := house(t)

	plan, err := scenario.PlanHouse(raw, netplan.Default().Exits)
	if err != nil {
		t.Fatal(err)
	}

	assets := scenario.HouseAssets{
		CAPath: "/run/pzlab/ca.pem", CertPath: "/run/pzlab/cert.pem", KeyPath: "/run/pzlab/key.pem",
		MixedPort: 2080, TestURL: testURL, Outbound: "",
		ECH: map[string]scenario.ECHFiles{
			"exit.example.net": {ConfigPath: "/run/pzlab/ech.pem", KeyPath: "/run/pzlab/echkey.pem"},
		},
	}

	client, server, err := scenario.RewriteHouse(raw, plan, assets)
	if err != nil {
		t.Fatal(err)
	}

	return string(client), server
}

func TestRewriteHouseClient(t *testing.T) {
	t.Parallel()

	c, _ := rewrite(t)

	gone := []string{
		"192.0.2.10", "198.51.100.20", "fake-ech-config", "tun-in", "geoip-ir",
		"clash_api", "/run/house", "probe.invalid", "\"pin\"",
	}
	for _, g := range gone {
		if strings.Contains(c, g) {
			t.Errorf("client still holds %q", g)
		}
	}

	for _, kept := range []string{"fake-hy2-password", "gecko", "\"lab-in\"", "/run/pzlab/ech.pem", testURL, ".ir"} {
		if !strings.Contains(c, kept) {
			t.Errorf("client lost %q", kept)
		}
	}
}

type serverConfig struct {
	Inbounds []struct {
		Type       string `json:"type"`
		Listen     string `json:"listen"`
		ListenPort int    `json:"listen_port"`
		Users      []struct {
			Password string `json:"password"`
		} `json:"users"`
		TLS struct {
			ECH *struct {
				KeyPath string `json:"key_path"`
			} `json:"ech"`
		} `json:"tls"`
	} `json:"inbounds"`
}

func TestRewriteHouseServer(t *testing.T) {
	t.Parallel()

	_, server := rewrite(t)

	var srv serverConfig

	err := json.Unmarshal(server, &srv)
	if err != nil {
		t.Fatal(err)
	}

	if len(srv.Inbounds) != 3 {
		t.Fatalf("server inbounds %+v", srv.Inbounds)
	}

	hy2 := srv.Inbounds[0]
	if hy2.Type != "hysteria2" || hy2.Listen != netip.MustParseAddr("198.18.1.1").String() ||
		hy2.Users[0].Password != "fake-hy2-password" {
		t.Fatalf("hysteria2 inbound %+v", hy2)
	}

	if ech := srv.Inbounds[1].TLS.ECH; ech == nil || ech.KeyPath != "/run/pzlab/echkey.pem" {
		t.Fatalf("anytls inbound lacks ECH: %+v", srv.Inbounds[1])
	}
}

func TestSlowChecks(t *testing.T) {
	t.Parallel()

	checks := scenario.Checks(netplan.Default(), scenario.Tunnel)
	slow := scenario.Slow(checks)

	for i, c := range slow {
		switch c.Probe {
		case scenario.ProbeDownload:
			if c.Bytes != scenario.SlowDownloadBytes {
				t.Errorf("download %d bytes", c.Bytes)
			}
		case scenario.ProbeUpload:
			if c.Bytes != scenario.SlowUploadBytes {
				t.Errorf("upload %d bytes", c.Bytes)
			}
		default:
			if c != checks[i] {
				t.Errorf("%s changed", c.Name)
			}
		}
	}

	if checks[2].Bytes != scenario.DownloadBytes {
		t.Error("Slow changed its input")
	}
}
