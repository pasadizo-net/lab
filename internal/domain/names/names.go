// Package names matches host names against the lists of a profile.
package names

import "strings"

// Match reports whether name is one of patterns or a subdomain of one, the
// way Iran's filter and sing-box's domain_suffix treat a listed name. A
// pattern that starts with a dot matches subdomains only. Case and a trailing
// dot are ignored.
func Match(name string, patterns []string) bool {
	name = Canonical(name)
	if name == "" {
		return false
	}

	for _, p := range patterns {
		p = Canonical(p)
		if p == "" {
			continue
		}

		if strings.HasPrefix(p, ".") {
			if strings.HasSuffix(name, p) {
				return true
			}

			continue
		}

		if name == p || strings.HasSuffix(name, "."+p) {
			return true
		}
	}

	return false
}

// Canonical lowers a name and removes a trailing dot.
func Canonical(name string) string {
	return strings.TrimSuffix(strings.ToLower(name), ".")
}

// minBase32Label is the shortest label LooksBase32 judges: shorter labels
// are words, hosts and service names, not encoded data.
const minBase32Label = 16

// LooksBase32 reports whether a DNS query name carries data in the base32
// alphabet of dnstt and its forks, as the rule reported from TCI judges it:
// the name has at least one label of 16 characters or more, and every such
// label uses only a-z and 2-7, so none holds a 0, 1, 8 or 9. An alphabet
// that mixes in those digits, as Xray's XDNS alphabet option does, makes long
// labels fail the test.
func LooksBase32(name string) bool {
	found := false

	for label := range strings.SplitSeq(Canonical(name), ".") {
		if len(label) < minBase32Label {
			continue
		}

		found = true

		for _, c := range []byte(label) {
			if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
				return false
			}
		}
	}

	return found
}
