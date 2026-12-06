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
