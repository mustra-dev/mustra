package agent

import (
	"testing"
)

const nftDebianStock = `table inet filter {
	chain input {
		type filter hook input priority filter; policy accept;
	}

	chain forward {
		type filter hook forward priority filter; policy accept;
	}

	chain output {
		type filter hook output priority filter; policy accept;
	}
}
`

const nftDocker = `table ip nat {
	chain DOCKER {
		iifname "docker0" counter packets 0 bytes 0 return
	}

	chain PREROUTING {
		type nat hook prerouting priority dstnat; policy accept;
		fib daddr type local counter packets 1 bytes 60 jump DOCKER
	}
}
table ip filter {
	chain FORWARD {
		type filter hook forward priority filter; policy drop;
		counter packets 0 bytes 0 jump DOCKER-USER
	}
}
`

// A host whose nftables rules only forward for Docker lets everything in.
func TestNftablesFirewallIsOnlyWhatFiltersIncomingTraffic(t *testing.T) {
	input := func(head, rules string) string {
		return "table inet fw {\n\tset allowed {\n\t\ttype ipv4_addr\n\t}\n\n\tchain input {\n\t\t" + head + "\n" + rules + "\t}\n}\n"
	}
	for _, c := range []struct {
		name, ruleset string
		on            bool
	}{
		{"nothing", "", false},
		{"Debian's stock file", nftDebianStock, false},
		{"Docker's own rules", nftDocker, false},
		{"both", nftDebianStock + nftDocker, false},
		{"drops by default", input("type filter hook input priority filter; policy drop;", ""), true},
		{"accepts by default, with a rule", input("type filter hook input priority filter; policy accept;", "\t\ttcp dport 23 drop\n"), true},
		{"with a comment only", input("type filter hook input priority filter; policy accept;", "\t\tcomment \"later\"\n"), false},
		{"behind Docker's", nftDocker + input("type filter hook input priority filter - 1; policy accept;", "\t\tct state invalid drop\n"), true},
	} {
		if got := nftFiltersInput(c.ruleset); got != c.on {
			t.Errorf("%s: %v", c.name, got)
		}
		fakeAptSystem(t, map[string]string{"nft": "/bin/cat <<'EOF'\n" + c.ruleset + "EOF"})
		if p := collectPosturePlatform(t.Context()); p.FirewallEngine != "nftables" || p.FirewallEnabled != c.on {
			t.Errorf("%s: posture %s %v", c.name, p.FirewallEngine, p.FirewallEnabled)
		}
	}
}
