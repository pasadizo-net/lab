package scenario

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// The house mode takes a real client configuration and moves its exits into
// the lab. The configuration is read at run time from a path the operator
// gives; it holds passwords and keys, so the lab never writes it anywhere but
// the sandbox's private /run, and the report names exits by tag, type and lab
// address only.

// Keys and values of a Pasadizo configuration that the rewrite uses often.
const (
	keyTag         = "tag"
	keyType        = "type"
	keyDirect      = "direct"
	keyShadowsocks = "shadowsocks"
	labInbound     = "lab-in"
	dnsLocal       = "dns-local"
)

// object is a JSON object of a Pasadizo configuration. The configuration is
// heterogeneous by nature, and the rewrite must keep every key it does not
// know, so it works on the decoded tree.
type object = map[string]any

// Errors of the house rewrite.
var (
	ErrHouse   = errors.New("scenario: house config")
	ErrTooMany = errors.New("scenario: house config has more exit addresses than the lab")
)

// supported are the outbound types whose server the lab can stand up: their
// inbound takes the same password and TLS settings as the outbound.
//
//nolint:gochecknoglobals // a fixed table
var supported = []string{"hysteria2", "anytls", "trojan", keyShadowsocks}

// groups are the outbound types that refer to other outbounds.
//
//nolint:gochecknoglobals // a fixed table
var groups = []string{"selector", "urltest", "fallback", "loadbalance"}

// HouseExit is one outbound of the house whose server moves into the lab.
type HouseExit struct {
	Tag  string `json:"tag"`
	Type string `json:"type"`
	Port int    `json:"port"`
	// Lab is the lab address the outbound now dials.
	Lab netip.Addr `json:"lab"`
	// ServerName is the TLS server name of the outbound, if any.
	ServerName string `json:"server_name,omitzero"`
	ECH        bool   `json:"ech,omitzero"`
	// server is the original address, kept to group outbounds by server; it
	// is never reported.
	server string
}

// HousePlan is what the rewrite will do, decided before any key is made.
type HousePlan struct {
	Exits []HouseExit `json:"exits"`
	// Stubbed are outbounds the lab cannot stand up (or tags that are not
	// defined in the file); each becomes an outbound that always fails, so
	// the groups that name them still load.
	Stubbed []string `json:"stubbed,omitzero"`
	// Notes say what else changed.
	Notes []string `json:"notes,omitzero"`
}

// ServerNames returns the TLS server names of the exits, once each.
func (h HousePlan) ServerNames() []string {
	var out []string

	for _, e := range h.Exits {
		if e.ServerName != "" && !slices.Contains(out, e.ServerName) {
			out = append(out, e.ServerName)
		}
	}

	return out
}

// ECHNames returns the server names whose outbounds use ECH, once each.
func (h HousePlan) ECHNames() []string {
	var out []string

	for _, e := range h.Exits {
		if e.ECH && !slices.Contains(out, e.ServerName) {
			out = append(out, e.ServerName)
		}
	}

	return out
}

// FirstExit returns the lab address of the first exit, the one a run cuts.
func (h HousePlan) FirstExit() (netip.Addr, bool) {
	if len(h.Exits) == 0 {
		return netip.Addr{}, false
	}

	return h.Exits[0].Lab, true
}

// HouseAssets are the files the rewrite points the configuration at.
type HouseAssets struct {
	CAPath    string
	CertPath  string
	KeyPath   string
	MixedPort int
	TestURL   string
	// ECH maps a server name to its new ECH config and key files.
	ECH map[string]ECHFiles
	// Outbound, when set, sends all of the probe's traffic to this outbound
	// or group instead of following the house's route.
	Outbound string
}

// ECHFiles are the two halves of an ECH key pair.
type ECHFiles struct {
	ConfigPath string
	KeyPath    string
}

func decode(raw []byte) (object, error) {
	var cfg object

	err := json.Unmarshal(raw, &cfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHouse, err)
	}

	return cfg, nil
}

func objects(v any) []object {
	list, _ := v.([]any)
	out := make([]object, 0, len(list))

	for _, item := range list {
		if o, ok := item.(object); ok {
			out = append(out, o)
		}
	}

	return out
}

func str(o object, key string) string {
	s, _ := o[key].(string)

	return s
}

func sub(o object, key string) object {
	s, _ := o[key].(object)

	return s
}

// PlanHouse reads a house configuration and decides which outbounds move
// into the lab, at which lab address.
func PlanHouse(raw []byte, exits []netip.Addr) (HousePlan, error) {
	cfg, err := decode(raw)
	if err != nil {
		return HousePlan{}, err
	}

	plan := HousePlan{Exits: nil, Stubbed: nil, Notes: nil}
	labOf := map[string]netip.Addr{}
	defined := map[string]bool{}

	for _, o := range objects(cfg["outbounds"]) {
		tag, typ := str(o, keyTag), str(o, keyType)
		defined[tag] = true

		switch {
		case slices.Contains(groups, typ):
		case typ == keyDirect && str(o, "bind_interface") == "" && o["routing_mark"] == nil:
		case slices.Contains(supported, typ) && str(o, "server") != "":
			server := str(o, "server")

			addr, err := labAddr(labOf, exits, server)
			if err != nil {
				return HousePlan{}, err
			}

			tls := sub(o, "tls")
			port, _ := o["server_port"].(float64)
			plan.Exits = append(plan.Exits, HouseExit{
				Tag: tag, Type: typ, Port: int(port), Lab: addr, server: server,
				ServerName: str(tls, "server_name"),
				ECH:        sub(tls, "ech")["enabled"] == true,
			})
		default:
			plan.Stubbed = append(plan.Stubbed, tag)
		}
	}

	for _, o := range objects(cfg["outbounds"]) {
		for _, ref := range refs(o) {
			if !defined[ref] && !slices.Contains(plan.Stubbed, ref) {
				plan.Stubbed = append(plan.Stubbed, ref)
				plan.Notes = append(plan.Notes, fmt.Sprintf("%q is named by a group but not defined in the file", ref))
			}
		}
	}

	return plan, nil
}

// labAddr returns the lab address of a house server, giving the next free
// one to a server seen for the first time.
func labAddr(labOf map[string]netip.Addr, exits []netip.Addr, server string) (netip.Addr, error) {
	if addr, ok := labOf[server]; ok {
		return addr, nil
	}

	if len(labOf) >= len(exits) {
		return netip.Addr{}, fmt.Errorf("%w: %d", ErrTooMany, len(exits))
	}

	addr := exits[len(labOf)]
	labOf[server] = addr

	return addr, nil
}

func refs(o object) []string {
	list, _ := o["outbounds"].([]any)
	out := make([]string, 0, len(list))

	for _, v := range list {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}

	return out
}

// RewriteHouse returns the client configuration with its exits in the lab,
// and a server configuration with one inbound for each exit, built from the
// outbound's own password and TLS settings.
func RewriteHouse(raw []byte, plan HousePlan, a HouseAssets) ([]byte, []byte, error) {
	cfg, err := decode(raw)
	if err != nil {
		return nil, nil, err
	}

	exitOf := map[string]HouseExit{}
	for _, e := range plan.Exits {
		exitOf[e.Tag] = e
	}

	outbounds := make([]any, 0, len(plan.Exits))
	inbounds := newInbounds()

	for _, o := range objects(cfg["outbounds"]) {
		tag := str(o, keyTag)

		switch e, isExit := exitOf[tag]; {
		case isExit:
			rewriteExit(o, e, a)
			inbounds.add(o, e, a)
		case slices.Contains(plan.Stubbed, tag):
			o = stub(tag)
		case slices.Contains(groups, str(o, keyType)) && o["url"] != nil:
			o["url"] = a.TestURL
		}

		outbounds = append(outbounds, o)
	}

	for _, tag := range plan.Stubbed {
		if !slices.ContainsFunc(objects(cfg["outbounds"]), func(o object) bool { return str(o, keyTag) == tag }) {
			outbounds = append(outbounds, stub(tag))
		}
	}

	cfg["outbounds"] = outbounds
	rewriteRest(cfg, a)

	client, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHouse, err)
	}

	server, err := json.MarshalIndent(object{
		"log":       object{"level": "warn"},
		"inbounds":  inbounds.list,
		"outbounds": []any{object{keyType: keyDirect, keyTag: keyDirect}},
	}, "", "  ")
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrHouse, err)
	}

	return client, server, nil
}

// stub is an outbound that always fails at once: a SOCKS server on the
// discard port of the client's own loopback, where nothing listens.
func stub(tag string) object {
	return object{keyType: "socks", keyTag: tag, "server": "127.0.0.1", "server_port": 9} //nolint:mnd // the discard port
}

// rewriteExit points an exit outbound at the lab: its address, the lab's CA,
// a new ECH config, and no binding to interfaces of the house.
func rewriteExit(o object, e HouseExit, a HouseAssets) {
	o["server"] = e.Lab.String()

	for _, k := range []string{
		"bind_interface", "routing_mark", "inet4_bind_address", "inet6_bind_address", "domain_resolver", "detour",
	} {
		delete(o, k)
	}

	if b := sub(o, "brutal_budget"); b != nil {
		// A budget shared over a socket names a path of the house.
		delete(b, "socket")
	}

	tls := sub(o, "tls")
	if tls == nil {
		return
	}

	for _, k := range []string{"certificate", "certificate_public_key_sha256", "insecure"} {
		delete(tls, k)
	}

	tls["certificate_path"] = a.CAPath

	if ech := sub(tls, "ech"); ech != nil && ech["enabled"] == true {
		delete(ech, "config")
		ech["config_path"] = a.ECH[e.ServerName].ConfigPath
	}
}

// rewriteRest replaces what a sandbox cannot have: the TUN inbound, remote
// rule sets, the DNS servers, the Clash API and the cache file.
func rewriteRest(cfg object, a HouseAssets) {
	tagsOfInbounds := make([]string, 0, len(objects(cfg["inbounds"])))
	for _, in := range objects(cfg["inbounds"]) {
		tagsOfInbounds = append(tagsOfInbounds, str(in, keyTag))
	}

	cfg["inbounds"] = []any{object{
		keyType: "mixed", keyTag: labInbound, "listen": "127.0.0.1", "listen_port": a.MixedPort,
	}}
	cfg["log"] = object{"level": "warn"}
	cfg["dns"] = object{"servers": []any{object{keyType: "local", keyTag: dnsLocal}}, "final": dnsLocal}

	delete(cfg, "experimental")
	delete(cfg, "endpoints")

	route := sub(cfg, "route")
	if route == nil {
		route = object{}
		cfg["route"] = route
	}

	for _, k := range []string{"rule_set", "auto_detect_interface", "default_interface", "default_mark"} {
		delete(route, k)
	}

	route["default_domain_resolver"] = dnsLocal

	if guard := sub(route, "egress_guard"); guard != nil {
		delete(guard, "rule_set")

		if len(guard) == 0 {
			delete(route, "egress_guard")
		}
	}

	rules := make([]any, 0, len(objects(route["rules"]))+1)
	if a.Outbound != "" {
		rules = append(rules, object{"inbound": labInbound, "outbound": a.Outbound})
	}

	for _, r := range objects(route["rules"]) {
		if usesRuleSet(r) {
			continue
		}

		if in, ok := r["inbound"]; ok {
			r["inbound"] = renameInbounds(in, tagsOfInbounds)
		}

		rules = append(rules, r)
	}

	route["rules"] = rules
}

func usesRuleSet(r object) bool {
	for k := range r {
		if k == "rule_set" || strings.HasPrefix(k, "geo") {
			return true
		}
	}

	return slices.ContainsFunc(objects(r["rules"]), usesRuleSet)
}

// renameInbounds points a rule's inbound match at the lab's inbound.
func renameInbounds(v any, tags []string) any {
	switch in := v.(type) {
	case string:
		if slices.Contains(tags, in) {
			return labInbound
		}

		return in
	case []any:
		out := make([]any, 0, len(in))
		for _, item := range in {
			out = append(out, renameInbounds(item, tags))
		}

		return out
	default:
		return v
	}
}

// inboundSet builds the lab server's inbounds, one per address, port and
// type; outbounds that share one add their users to it.
type inboundSet struct {
	list  []any
	index map[string]object
}

func newInbounds() *inboundSet {
	return &inboundSet{list: nil, index: map[string]object{}}
}

func (s *inboundSet) add(o object, e HouseExit, a HouseAssets) {
	key := fmt.Sprintf("%s|%d|%s", e.Lab, e.Port, e.Type)

	user := object{"password": str(o, "password")}
	if e.Type == keyShadowsocks {
		user = nil
	}

	if in, ok := s.index[key]; ok {
		if user != nil {
			in["users"] = append(in["users"].([]any), user) //nolint:forcetypeassert // set below as []any
		}

		return
	}

	in := object{keyType: e.Type, keyTag: e.Tag, "listen": e.Lab.String(), "listen_port": e.Port}

	switch e.Type {
	case keyShadowsocks:
		in["method"] = o["method"]
		in["password"] = o["password"]
	default:
		in["users"] = []any{user}
	}

	if obfs := sub(o, "obfs"); obfs != nil {
		in["obfs"] = obfs
	}

	if t := sub(o, "transport"); t != nil {
		in["transport"] = t
	}

	if sub(o, "tls")["enabled"] == true {
		tls := object{"enabled": true, "server_name": e.ServerName, "certificate_path": a.CertPath, "key_path": a.KeyPath}
		if e.ECH {
			tls["ech"] = object{"enabled": true, "key_path": a.ECH[e.ServerName].KeyPath}
		}

		in["tls"] = tls
	}

	s.index[key] = in
	s.list = append(s.list, in)
}
