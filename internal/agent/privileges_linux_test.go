//go:build linux

package agent

import "testing"

// Root with every capability its kernel has was reported as an unprivileged
// container on kernels that know 37 or 40 of them (RHEL 7, RHEL 8.4).
func TestCapsTrimmed(t *testing.T) {
	for name, c := range map[string]struct {
		mask string
		last int
		want bool
	}{
		"RHEL 7":              {"0000001fffffffff", 36, false},
		"RHEL 8, Debian 10":   {"0000003fffffffff", 37, false},
		"RHEL 8.4, Linux 5.8": {"000000ffffffffff", 39, false},
		"Linux 5.9 and later": {"000001ffffffffff", 40, false},
		"Docker":              {"00000000a80425fb", 40, true},
		"Docker on RHEL 8":    {"00000000a80425fb", 37, true},
		"not readable":        {"", 40, false},
		"unknown kernel":      {"00000000a80425fb", -1, false},
	} {
		if got := capsTrimmed(c.mask, c.last); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}
