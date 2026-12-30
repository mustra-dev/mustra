package agent

import "testing"

func TestMacFirewallBlockingEverythingIsOn(t *testing.T) {
	for out, want := range map[string]bool{
		"Firewall is enabled. (State = 1)\n":                                         true,
		"Firewall is disabled. (State = 0)\n":                                        false,
		"Firewall is set to block all non-essential incoming connections \n":         true,
		"Firewall is blocking all non-essential incoming connections. (State = 2)\n": true,
	} {
		if got := macFirewallOn(out); got != want {
			t.Errorf("%q: %v, want %v", out, got, want)
		}
	}
}
