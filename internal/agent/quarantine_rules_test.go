package agent

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

func testPlan(t *testing.T) quarantinePlan {
	t.Helper()
	allow, err := parseQuarantineAllow([]proto.QuarantineAllow{
		{CIDR: "198.51.100.0/24", Port: 22, Protocol: "tcp"},
		{CIDR: "2001:db8::5"},
		{CIDR: "192.0.2.7", Port: 514},
	})
	if err != nil {
		t.Fatal(err)
	}
	return quarantinePlan{
		Brokers: []netip.AddrPort{
			netip.MustParseAddrPort("203.0.113.10:4222"),
			netip.MustParseAddrPort("[2001:db8::10]:4222"),
			netip.MustParseAddrPort("203.0.113.10:4222"), // duplicate
		},
		Resolvers: []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("127.0.0.53"), netip.MustParseAddr("fe80::1%eth0")},
		Allow:     allow,
	}.normalize()
}

func TestParseQuarantineAllow(t *testing.T) {
	good := []proto.QuarantineAllow{
		{CIDR: "10.1.2.3"}, {CIDR: "10.0.0.0/8", Port: 443}, {CIDR: "2001:db8::/32", Protocol: "UDP"},
		{CIDR: " 10.9.9.9/24 ", Protocol: "any"},
	}
	got, err := parseQuarantineAllow(good)
	if err != nil {
		t.Fatal(err)
	}
	if got[0].Prefix.String() != "10.1.2.3/32" || got[2].Proto != "udp" || got[3].Prefix.String() != "10.9.9.0/24" || got[3].Proto != "" {
		t.Fatalf("parsed %+v", got)
	}
	for _, bad := range []proto.QuarantineAllow{
		{CIDR: "0.0.0.0/0"}, {CIDR: "::/0"}, {CIDR: "example.com"}, {CIDR: "10.0.0.1", Port: 70000},
		{CIDR: "10.0.0.1", Protocol: "icmp"}, {CIDR: "fe80::1%eth0"}, {CIDR: "10.0.0.1; rm -rf /"},
		{CIDR: "::ffff:10.0.0.1"},
	} {
		if _, err := parseQuarantineAllow([]proto.QuarantineAllow{bad}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	many := make([]proto.QuarantineAllow, proto.QuarantineMaxAllow+1)
	for i := range many {
		many[i] = proto.QuarantineAllow{CIDR: "10.0.0.1"}
	}
	if _, err := parseQuarantineAllow(many); err == nil {
		t.Error("accepted more exceptions than the limit")
	}
}

func TestQuarantinePlanNormalize(t *testing.T) {
	p := testPlan(t)
	if len(p.Brokers) != 2 {
		t.Errorf("brokers not deduplicated: %v", p.Brokers)
	}
	// Loopback resolvers are reached over loopback; zones are dropped.
	if !slices.Equal(p.Resolvers, []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("fe80::1")}) {
		t.Errorf("resolvers %v", p.Resolvers)
	}
	if !p.equal(testPlan(t)) {
		t.Error("the same inputs gave different plans")
	}
}

func TestNftQuarantineScript(t *testing.T) {
	s := nftQuarantineScript(testPlan(t))
	for _, want := range []string{
		"table inet mustra_quarantine\ndelete table inet mustra_quarantine\n",
		"type filter hook input priority -5; policy drop;",
		"type filter hook output priority -5; policy drop;",
		"type filter hook forward priority -5; policy drop;",
		`iif "lo" accept`, `oif "lo" accept`,
		"udp sport 68 udp dport 67 accept",
		"ip daddr 203.0.113.10 tcp dport 4222 accept",
		"ip saddr 203.0.113.10 tcp sport 4222 accept",
		"ip6 daddr 2001:db8::10 tcp dport 4222 accept",
		"ip daddr 192.0.2.53 udp dport 53 accept",
		"ip6 daddr fe80::1 tcp dport 53 accept",
		"ip daddr 198.51.100.0/24 tcp dport 22 accept",
		"ip saddr 198.51.100.0/24 tcp dport 22 accept",
		"ip daddr 192.0.2.7/32 udp dport 514 accept",
		"ip6 daddr 2001:db8::5/128 accept",
		"nd-neighbor-solicit",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("nft script lacks %q:\n%s", want, s)
		}
	}
	// Nothing established is let through as such: that is what would keep
	// a pre-existing session alive.
	if strings.Contains(s, "established") || strings.Contains(s, "ct state") {
		t.Errorf("nft script allows established traffic:\n%s", s)
	}
	// The broker is allowed only on its port.
	if strings.Contains(s, "ip daddr 203.0.113.10 accept") {
		t.Error("the broker is allowed on every port")
	}
	if got := nftQuarantineReleaseScript(); !strings.Contains(got, "delete table inet mustra_quarantine") || strings.Contains(got, "flush ruleset") {
		t.Errorf("release script %q", got)
	}
}

func TestIptablesQuarantineRestore(t *testing.T) {
	p := testPlan(t)
	v4 := iptablesQuarantineRestore(p, false, []int{2, 0, 1})
	v6 := iptablesQuarantineRestore(p, true, nil)
	for _, want := range []string{
		"*filter\n:MUSTRA-QUARANTINE-IN - [0:0]",
		"-A MUSTRA-QUARANTINE-IN -i lo -j RETURN",
		"-A MUSTRA-QUARANTINE-OUT -d 203.0.113.10/32 -p tcp --dport 4222 -j RETURN",
		"-A MUSTRA-QUARANTINE-IN -s 203.0.113.10/32 -p tcp --sport 4222 -j RETURN",
		"-A MUSTRA-QUARANTINE-OUT -d 192.0.2.53/32 -p udp --dport 53 -j RETURN",
		"-A MUSTRA-QUARANTINE-OUT -p udp --sport 68 --dport 67 -j RETURN",
		"-A MUSTRA-QUARANTINE-IN -j DROP", "-A MUSTRA-QUARANTINE-OUT -j DROP", "-A MUSTRA-QUARANTINE-FWD -j DROP",
		// The jumps from before go in the same step, each as often as it is there.
		"\n-D INPUT -j MUSTRA-QUARANTINE-IN\n-D INPUT -j MUSTRA-QUARANTINE-IN\n-I INPUT 1 -j MUSTRA-QUARANTINE-IN\n" +
			"-I OUTPUT 1 -j MUSTRA-QUARANTINE-OUT\n-D FORWARD -j MUSTRA-QUARANTINE-FWD\n-I FORWARD 1 -j MUSTRA-QUARANTINE-FWD\n",
		"COMMIT\n",
	} {
		if !strings.Contains(v4, want) {
			t.Errorf("iptables input lacks %q:\n%s", want, v4)
		}
	}
	// Allowed traffic returns to the builtin chain rather than being
	// accepted past everybody else's rules.
	if strings.Contains(v4, "-j ACCEPT") || strings.Contains(v6, "-j ACCEPT") {
		t.Error("the quarantine chain ACCEPTs, bypassing the host's own rules")
	}
	if strings.Contains(v4, "2001:db8") || strings.Contains(v6, "203.0.113") {
		t.Error("a family's addresses leaked into the other family's rules")
	}
	for _, want := range []string{"-d 2001:db8::10/128 -p tcp --dport 4222 -j RETURN", "--icmpv6-type 135", "-p udp --sport 546 --dport 547", "-d 2001:db8::5/128 -j RETURN"} {
		if !strings.Contains(v6, want) {
			t.Errorf("ip6tables input lacks %q:\n%s", want, v6)
		}
	}
	for _, argv := range iptablesQuarantineCleanup("iptables") {
		if !strings.HasPrefix(argv[len(argv)-1], "MUSTRA-QUARANTINE-") {
			t.Errorf("cleanup touches a chain that is not mustra's: %v", argv)
		}
	}
}

func TestPFQuarantineRules(t *testing.T) {
	s := pfQuarantineRules(testPlan(t))
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if lines[len(lines)-1] != "block drop quick all" {
		t.Errorf("last rule is %q, want the catch-all block", lines[len(lines)-1])
	}
	for _, l := range lines {
		if !strings.Contains(l, " quick") {
			t.Errorf("rule without quick: %q", l)
		}
	}
	for _, want := range []string{
		"pass quick on lo0 all",
		"pass out quick inet proto tcp to 203.0.113.10 port 4222 flags any",
		"pass in quick inet proto tcp from 203.0.113.10 port 4222 flags any",
		"pass out quick inet6 proto tcp to 2001:db8::10 port 4222 flags any",
		"pass out quick inet proto udp to 192.0.2.53 port 53",
		"pass in quick inet proto tcp from 198.51.100.0/24 to any port 22 flags any",
		"pass out quick inet6 to 2001:db8::5/128",
		"icmp6-type { routersol, routeradv, neighbrsol, neighbradv }",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("pf rules lack %q:\n%s", want, s)
		}
	}
	if !strings.HasPrefix(quarantinePFAnchor, "com.apple/") {
		t.Error("the anchor is not under com.apple/, which the stock pf.conf evaluates")
	}
	if tok, err := pfEnableToken("No ALTQ support in kernel\npf enabled\nToken : 18446744073709551615\n"); err != nil || tok != "18446744073709551615" {
		t.Errorf("token %q, %v", tok, err)
	}
	if _, err := pfEnableToken("pf enabled\n"); err == nil {
		t.Error("no token parsed as one")
	}
}

func TestComplementRanges(t *testing.T) {
	keep := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("10.1.0.0/16"), // nested
		netip.MustParsePrefix("192.0.2.7/32"), netip.MustParsePrefix("0.0.0.0/32"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	got := complementRanges(keep, false)
	want := []string{"0.0.0.1-9.255.255.255", "11.0.0.0-192.0.2.6", "192.0.2.8-255.255.255.255"}
	if !slices.Equal(got, want) {
		t.Errorf("v4 complement %v, want %v", got, want)
	}
	got6 := complementRanges(keep, true)
	want6 := []string{"::-2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}
	if !slices.Equal(got6, want6) {
		t.Errorf("v6 complement %v, want %v", got6, want6)
	}
	if got := complementRanges(nil, false); !slices.Equal(got, []string{"0.0.0.0-255.255.255.255"}) {
		t.Errorf("complement of nothing %v", got)
	}
	if got := complementRanges([]netip.Prefix{netip.MustParsePrefix("255.255.255.0/24")}, false); !slices.Equal(got, []string{"0.0.0.0-255.255.254.255"}) {
		t.Errorf("complement reaching the top %v", got)
	}
	if got := complementPorts([]uint16{67, 547, 67}); !slices.Equal(got, []string{"1-66", "68-546", "548-65535"}) {
		t.Errorf("port complement %v", got)
	}
	if got := complementPorts([]uint16{1, 65535}); !slices.Equal(got, []string{"2-65534"}) {
		t.Errorf("port complement at the edges %v", got)
	}
}

func TestWindowsQuarantineScripts(t *testing.T) {
	s := windowsQuarantineApplyScript(testPlan(t), []string{"Domain", "Public"})
	for _, want := range []string{
		"$g = 'Mustra Quarantine'",
		"Get-NetFirewallRule -Group $g -ErrorAction SilentlyContinue | Remove-NetFirewallRule",
		"$inUse = @('Domain','Public')",
		"AllowLocalFirewallRules",
		"Add-QuarantineRule 'broker 203.0.113.10:4222' @{Direction='Outbound'; Action='Allow'; Protocol='TCP'; RemoteAddress='203.0.113.10'; RemotePort='4222'}",
		"Add-QuarantineRule 'DNS UDP 192.0.2.53' @{Direction='Outbound'; Action='Allow'; Protocol='UDP'; RemoteAddress='192.0.2.53'; RemotePort='53'}",
		"Protocol='TCP'; RemoteAddress='198.51.100.0/24'; LocalPort='22'",
		"Add-QuarantineRule 'block TCP out' @{Direction='Outbound'; Action='Block'; Protocol='TCP'; RemoteAddress=$others}",
		"RemotePort=$udpRemote",
		"'1-66','68-546','548-65535'",
		"'203.0.113.11-",
		"Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("Windows script lacks %q:\n%s", want, s)
		}
	}
	// The kept broker address is outside every block range.
	if strings.Contains(s, "'203.0.113.10-") || strings.Contains(s, "-203.0.113.10'") {
		t.Errorf("the broker's address is inside a block range:\n%s", s)
	}
	// Every rule it creates is in mustra's group.
	if strings.Count(s, "New-NetFirewallRule") != 1 || !strings.Contains(s, "$a.Group = $g") {
		t.Error("rules are created outside the group helper")
	}

	saved := []winProfile{
		{Name: "Domain", Enabled: "True", DefaultInboundAction: "Block", DefaultOutboundAction: "Allow"},
		{Name: "Public", Enabled: "NotConfigured", DefaultInboundAction: "NotConfigured", DefaultOutboundAction: "NotConfigured"},
	}
	r, err := windowsQuarantineReleaseScript(saved)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Get-NetFirewallRule -Group 'Mustra Quarantine' -ErrorAction SilentlyContinue | Remove-NetFirewallRule",
		"Set-NetFirewallProfile -Profile Domain -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow",
		"Set-NetFirewallProfile -Profile Public -Enabled NotConfigured",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("release script lacks %q:\n%s", want, r)
		}
	}
	// Values from disk outside the enums are refused, never written into
	// a script that runs as SYSTEM.
	if _, err := windowsQuarantineReleaseScript([]winProfile{{Name: "Domain", Enabled: "True; Remove-Item C:\\", DefaultInboundAction: "Block", DefaultOutboundAction: "Allow"}}); err == nil {
		t.Error("an injected profile value was accepted")
	}
	// With nothing saved, only the rules go.
	if r, _ := windowsQuarantineReleaseScript(nil); strings.Contains(r, "Set-NetFirewallProfile") {
		t.Error("release without saved settings changed the profiles")
	}
}

func TestBrokerEndpointsAndResolvers(t *testing.T) {
	// The configured URL is a comma-separated list; duplicates and
	// unparsable entries drop out.
	got := brokerEndpoints(strings.Split("tls://nats.example.test:4443, nats://10.0.0.5,wss://ws.example.test,nats.example.test:4443,[2001:db8::1]:4222,,nats://", ","))
	want := []string{"nats.example.test:4443", "10.0.0.5:4222", "ws.example.test:443", "[2001:db8::1]:4222"}
	if !slices.Equal(got, want) {
		t.Errorf("endpoints %v, want %v", got, want)
	}
	rc := "# comment\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nsearch example.test\nnameserver bogus\n"
	if got := parseResolvConf(rc); len(got) != 2 || got[1].Zone() != "" {
		t.Errorf("resolv.conf %v", got)
	}
	sc := "resolver #1\n  search domain[0] : example.test\n  nameserver[0] : 192.0.2.53\n  nameserver[1] : 2001:db8::53\n  flags    : Request A records\n"
	if got := parseScutilDNS(sc); len(got) != 2 {
		t.Errorf("scutil %v", got)
	}
}
