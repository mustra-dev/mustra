package agent

import (
	"testing"
)

// Ubuntu comes with ufw and Red Hat with firewalld. Left installed and
// switched off, they hid the firewall the administrator uses.
func TestFirewallBesideOneThatIsSwitchedOff(t *testing.T) {
	const (
		ufwOff       = "echo 'Status: inactive'"
		firewalldOff = "echo 'not running'; exit 252"
		rhel7        = "cat <<'EOF'\n-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n-A INPUT -j REJECT --reject-with icmp-host-prohibited\nEOF"
		fail2ban     = "cat <<'EOF'\n-P INPUT ACCEPT\n-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd\nEOF"
	)
	nft := func(head, rule string) string {
		return "cat <<'EOF'\ntable inet fw {\n\tchain input {\n\t\ttype filter hook input priority filter; " + head + "\n\t\t" + rule + "\n\t}\n}\nEOF"
	}
	for _, c := range []struct {
		name   string
		tools  map[string]string
		engine string
		on     bool
	}{
		{"ufw on", map[string]string{"ufw": "echo 'Status: active'", "firewall-cmd": firewalldOff}, "ufw", true},
		{"ufw off, nothing else", map[string]string{"ufw": ufwOff}, "ufw", false},
		{"ufw off, firewalld on", map[string]string{"ufw": ufwOff, "firewall-cmd": "echo running"}, "firewalld", true},
		{"ufw off, nftables drops", map[string]string{"ufw": ufwOff, "nft": nft("policy drop;", "tcp dport 22 accept")}, "nftables", true},
		{"ufw off, nftables refuses the rest", map[string]string{"ufw": ufwOff, "nft": nft("policy accept;", "counter packets 3 bytes 180 reject with icmp type host-prohibited")}, "nftables", true},
		{"ufw off, another program's rule", map[string]string{"ufw": ufwOff, "nft": nft("policy accept;", "tcp dport 22 counter packets 0 bytes 0 drop")}, "ufw", false},
		{"ufw off, nftables that accepts", map[string]string{"ufw": ufwOff, "nft": "/bin/cat <<'EOF'\n" + nftDebianStock + nftDocker + "EOF"}, "ufw", false},
		{"firewalld off, iptables-services", map[string]string{"firewall-cmd": firewalldOff, "iptables": rhel7}, "iptables", true},
		{"firewalld off, fail2ban", map[string]string{"firewall-cmd": firewalldOff, "iptables": fail2ban}, "firewalld", false},
		{"iptables alone", map[string]string{"iptables": fail2ban}, "iptables", true},
		{"none", map[string]string{}, "none", false},
	} {
		for name, script := range c.tools {
			if len(script) > 3 && script[:3] == "cat" {
				c.tools[name] = "/bin/" + script // PATH holds only the tools
			}
		}
		fakeAptSystem(t, c.tools)
		if p := collectPosturePlatform(t.Context()); p.FirewallEngine != c.engine || p.FirewallEnabled != c.on {
			t.Errorf("%s: %s %v", c.name, p.FirewallEngine, p.FirewallEnabled)
		}
	}
}
