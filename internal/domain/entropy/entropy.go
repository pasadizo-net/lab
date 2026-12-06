// Package entropy is the heuristic China's filter was found to use in 2023 to
// block fully encrypted traffic (Wu et al., "How the Great Firewall of China
// Detects and Blocks Fully Encrypted Traffic", USENIX Security 2023). It looks
// only at the first data packet a client sends on a TCP connection.
//
// Iran has not been shown to use it. The lab offers it to see how the first
// packet of each protocol looks to such a rule.
package entropy

import "math/bits"

const (
	// popcountLow and popcountHigh bound the average number of set bits per
	// byte: random data averages four, so a payload outside the bounds is
	// not random (exemption 1).
	popcountLow  = 3.4
	popcountHigh = 4.6
	// printablePrefix is the length of a printable prefix that exempts a
	// payload (exemption 2).
	printablePrefix = 6
	// printableShare is the share of printable bytes above which a payload
	// is exempt (exemption 3).
	printableShare = 0.5
	// printableRun is the length of a printable run above which a payload is
	// exempt (exemption 4).
	printableRun = 20
	printableMin = 0x20
	printableMax = 0x7e
)

// Reason says why a payload was exempt, or that it was not.
type Reason string

// The exemptions of the paper, in the order it lists them.
const (
	NotExempt       Reason = ""
	ExPopcount      Reason = "popcount"
	ExPrefix        Reason = "printable-prefix"
	ExShare         Reason = "printable-share"
	ExRun           Reason = "printable-run"
	ExProtocol      Reason = "known-protocol"
	ExEmpty         Reason = "empty"
	minPayloadBytes        = 1
)

// Exempt returns why the first payload of a connection is exempt from
// blocking, or NotExempt when it looks fully encrypted.
func Exempt(p []byte) Reason {
	if len(p) < minPayloadBytes {
		return ExEmpty
	}

	ones := 0
	for _, b := range p {
		ones += bits.OnesCount8(b)
	}

	avg := float64(ones) / float64(len(p))
	if avg <= popcountLow || avg >= popcountHigh {
		return ExPopcount
	}

	if len(p) >= printablePrefix && allPrintable(p[:printablePrefix]) {
		return ExPrefix
	}

	printable, run, longest := 0, 0, 0

	for _, b := range p {
		if isPrintable(b) {
			printable++
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}

	if float64(printable)/float64(len(p)) > printableShare {
		return ExShare
	}

	if longest > printableRun {
		return ExRun
	}

	if knownProtocol(p) {
		return ExProtocol
	}

	return NotExempt
}

func isPrintable(b byte) bool {
	return b >= printableMin && b <= printableMax
}

func allPrintable(p []byte) bool {
	for _, b := range p {
		if !isPrintable(b) {
			return false
		}
	}

	return true
}

// knownProtocol matches the TLS and HTTP fingerprints of exemption 5.
func knownProtocol(p []byte) bool {
	const tlsHeader = 3
	if len(p) >= tlsHeader && p[0] >= 0x16 && p[0] <= 0x17 && p[1] == 0x03 && p[2] <= 0x09 {
		return true
	}

	for _, m := range []string{"GET ", "PUT ", "POST ", "HEAD "} {
		if len(p) >= len(m) && string(p[:len(m)]) == m {
			return true
		}
	}

	return false
}
