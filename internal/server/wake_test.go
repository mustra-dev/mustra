package server

import (
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

func wakeEP(id, site string, online bool, seen time.Time, ifaces ...proto.NetworkInterfaceInfo) wakeEndpoint {
	return wakeEndpoint{AgentID: id, Hostname: strings.ToUpper(id), Site: site, Online: online, Managed: true,
		LastHeartbeat: seen, HasInventory: true, NICs: wakeNICsFromSnapshot(ifaces)}
}

func nic(name, mac string, addrs ...string) proto.NetworkInterfaceInfo {
	return proto.NetworkInterfaceInfo{Name: name, MAC: mac, Addresses: addrs, Up: true}
}

func TestWakeNICsSkipHostOnlyNetworks(t *testing.T) {
	got := wakeNICsFromSnapshot([]proto.NetworkInterfaceInfo{
		nic("lo", "", "127.0.0.1/8", "::1/128"),
		nic("eth0", "3C-52-82-1A-4E-07", "192.168.40.17/24", "fe80::1/64", "169.254.3.3/16"),
		nic("docker0", "02:42:ac:11:00:01", "172.17.0.1/16"),
		nic("virbr0", "52:54:00:aa:bb:cc", "192.168.122.1/24"),
		nic("vEthernet (WSL)", "00:15:5d:01:02:03", "172.20.0.1/20"),
		nic("wg0", "", "198.18.0.2/32"),
		nic("Wi-Fi", "a4:83:e7:00:00:01", "203.0.113.3/22"),
	})
	want := []string{"eth0 3c:52:82:1a:4e:07 192.168.40.0/24", "Wi-Fi a4:83:e7:00:00:01 203.0.112.0/22"}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i, n := range got {
		if s := n.Interface + " " + n.MAC + " " + n.Prefix.String(); s != want[i] {
			t.Errorf("nic %d = %s, want %s", i, s, want[i])
		}
	}
}

func TestPlanWakeChoosesRelaysOnTheSameSubnet(t *testing.T) {
	now := time.Now()
	target := wakeEP("target", "hq", false, now.Add(-time.Hour), nic("eth0", "3c:52:82:1a:4e:07", "192.168.40.17/24"))
	fleet := []wakeEndpoint{
		target,
		// Same subnet, other site, heard from most recently.
		wakeEP("recent", "branch", true, now, nic("eth0", "aa:00:00:00:00:01", "192.168.40.30/24")),
		// Same subnet and site.
		wakeEP("samesite", "hq", true, now.Add(-time.Minute), nic("eth0", "aa:00:00:00:00:02", "192.168.40.31/24")),
		// Same subnet, other site, but has seen the target's MAC.
		wakeEP("neighbour", "branch", true, now.Add(-2*time.Minute), nic("en0", "aa:00:00:00:00:03", "192.168.40.32/24")),
		// Same subnet, offline.
		wakeEP("asleep", "hq", false, now.Add(-time.Hour), nic("eth0", "aa:00:00:00:00:04", "192.168.40.33/24")),
		// Different prefix length: a different network.
		wakeEP("wider", "hq", true, now, nic("eth0", "aa:00:00:00:00:05", "192.168.40.34/23")),
		// Only shares a Docker bridge.
		wakeEP("docker", "hq", true, now, nic("docker0", "02:42:00:00:00:06", "172.17.0.1/16")),
	}
	neighbours := map[string]map[string]bool{"neighbour": {"3c:52:82:1a:4e:07": true}}
	plan := planWake([]wakeEndpoint{target}, fleet, nil, neighbours)
	if len(plan) != 1 || plan[0].Status != "ready" {
		t.Fatalf("plan = %+v", plan)
	}
	var order []string
	for _, c := range plan[0].Candidates {
		order = append(order, c.AgentID)
		if len(c.Targets) != 1 || c.Targets[0].MAC != "3c:52:82:1a:4e:07" || c.Targets[0].Subnet != "192.168.40.0/24" {
			t.Errorf("%s would send %+v", c.AgentID, c.Targets)
		}
	}
	if got := strings.Join(order, ","); got != "neighbour,samesite,recent" {
		t.Errorf("relay order = %s, want neighbour,samesite,recent", got)
	}
	if !plan[0].Candidates[0].SeenMAC || !plan[0].Candidates[1].SameSite {
		t.Errorf("ranking reasons lost: %+v", plan[0].Candidates)
	}
}

func TestPlanWakeExplainsWhyNot(t *testing.T) {
	now := time.Now()
	online := wakeEP("up", "hq", true, now, nic("eth0", "aa:00:00:00:00:01", "192.168.40.30/24"))
	noInv := wakeEndpoint{AgentID: "noinv", Hostname: "NOINV", Managed: true}
	noMAC := wakeEP("nomac", "hq", false, now, nic("tun0", "", "192.168.50.2/24"))
	alone := wakeEP("alone", "hq", false, now, nic("eth0", "aa:00:00:00:00:02", "198.51.100.9/24"))
	allAsleep := wakeEP("allasleep", "hq", false, now, nic("eth0", "aa:00:00:00:00:03", "192.0.2.8/24"))
	peerAsleep := wakeEP("peerasleep", "hq", false, now, nic("eth0", "aa:00:00:00:00:04", "192.0.2.9/24"))
	scoped := wakeEP("scoped", "hq", false, now, nic("eth0", "aa:00:00:00:00:05", "192.168.40.40/24"))
	fleet := []wakeEndpoint{online, noInv, noMAC, alone, allAsleep, peerAsleep, scoped}
	plan := planWake([]wakeEndpoint{online, noInv, noMAC, alone, allAsleep, scoped}, fleet,
		map[string]bool{"scoped": true, "alone": true}, nil)
	want := map[string][2]string{
		"up":        {"already_online", "online"},
		"noinv":     {"no_relay", "no network inventory"},
		"nomac":     {"no_relay", "no network with a MAC"},
		"alone":     {"no_relay", "no other endpoint has reported an address on 198.51.100.0/24"},
		"allasleep": {"no_relay", "the 1 other endpoint(s) on 192.0.2.0/24 are all offline"},
		"scoped":    {"no_relay", "outside your management rights"},
	}
	for _, p := range plan {
		w := want[p.AgentID]
		if p.Status != w[0] || !strings.Contains(p.Reason, w[1]) {
			t.Errorf("%s: %s %q, want %s containing %q", p.AgentID, p.Status, p.Reason, w[0], w[1])
		}
	}
}

func TestPlanWakeCoversEveryNIC(t *testing.T) {
	now := time.Now()
	target := wakeEP("dual", "", false, now,
		nic("eth0", "aa:00:00:00:00:10", "192.168.1.10/24"),
		nic("eth1", "aa:00:00:00:00:11", "192.168.2.10/24"))
	r1 := wakeEP("r1", "", true, now, nic("eth0", "aa:00:00:00:00:20", "192.168.1.20/24"))
	r2 := wakeEP("r2", "", true, now, nic("eth0", "aa:00:00:00:00:21", "192.168.2.20/24"),
		nic("eth1", "aa:00:00:00:00:22", "192.168.1.21/24"))
	plan := planWake([]wakeEndpoint{target}, []wakeEndpoint{target, r1, r2}, nil, nil)
	if plan[0].Status != "ready" || len(plan[0].Candidates) != 2 || len(plan[0].Wakeable) != 2 {
		t.Fatalf("plan = %+v", plan[0])
	}
	for _, c := range plan[0].Candidates {
		if c.AgentID == "r2" && len(c.Targets) != 2 {
			t.Errorf("r2 should wake both cards: %+v", c.Targets)
		}
	}
}

func TestWakeRequestBounds(t *testing.T) {
	r := wakeRequest{}
	if err := r.normalise(); err != nil || r.RelaysPerTarget != 2 || r.WaitMinutes != 10 {
		t.Fatalf("defaults: %+v %v", r, err)
	}
	for _, bad := range []wakeRequest{{RelaysPerTarget: 6}, {WaitMinutes: 61}, {RelaysPerTarget: -1}, {SecureOn: "zz"}} {
		if err := bad.normalise(); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
}

func nic6(name, mac string, relays bool, addrs ...string) proto.NetworkInterfaceInfo {
	n := nic(name, mac, addrs...)
	n.WakeRelayIPv6 = relays
	return n
}

func TestPlanWakeOnAnIPv6OnlyNetwork(t *testing.T) {
	now := time.Now()
	const mac = "3c:52:82:1a:4e:07"
	target := wakeEP("target", "", false, now.Add(-time.Hour), nic("eth0", mac, "2001:db8:1::17/64", "fe80::17/64"))
	old := wakeEP("old", "", true, now, nic("eth0", "aa:00:00:00:00:01", "2001:db8:1::30/64", "fe80::30/64"))
	fleet := []wakeEndpoint{
		target, old,
		wakeEP("new", "", true, now.Add(-time.Minute), nic6("eth0", "aa:00:00:00:00:02", true, "2001:db8:1::31/64")),
		// Another network; the link-local prefix they share says nothing.
		wakeEP("elsewhere", "", true, now, nic6("eth0", "aa:00:00:00:00:03", true, "2001:db8:2::31/64", "fe80::31/64")),
	}
	p := planWake([]wakeEndpoint{target}, fleet, nil, nil)[0]
	if p.Status != "ready" || len(p.Candidates) != 1 || p.Candidates[0].AgentID != "new" {
		t.Fatalf("plan = %+v", p)
	}
	if ts := p.Candidates[0].Targets; len(ts) != 1 || ts[0].MAC != mac || ts[0].Subnet != "2001:db8:1::/64" {
		t.Errorf("would send %+v", ts)
	}
	if len(p.Wakeable) != 0 {
		t.Errorf("the server would broadcast on IPv6: %+v", p.Wakeable)
	}
	// Only an older agent there: it is not asked, and the reason says so.
	p = planWake([]wakeEndpoint{target}, []wakeEndpoint{target, old}, nil, nil)[0]
	if p.Status != "no_relay" || !strings.Contains(p.Reason, "needs a newer agent") {
		t.Errorf("plan = %+v", p)
	}
	// DHCPv6 leases are single addresses; what matches is the network each
	// agent read from its routes.
	lease := func(ifc proto.NetworkInterfaceInfo, onLink ...string) proto.NetworkInterfaceInfo {
		ifc.OnLink = onLink
		return ifc
	}
	leased := wakeEP("leased", "", false, now, lease(nic("eth0", mac, "2001:db8:1::a/128"), "2001:db8:1::/64"))
	p = planWake([]wakeEndpoint{leased}, []wakeEndpoint{leased,
		wakeEP("relay", "", true, now, lease(nic6("eth0", "aa:00:00:00:00:06", true, "2001:db8:1::b/128"), "2001:db8:1::/64")),
		wakeEP("unread", "", true, now, nic6("eth0", "aa:00:00:00:00:07", true, "2001:db8:1::c/128")),
	}, nil, nil)[0]
	if p.Status != "ready" || len(p.Candidates) != 1 || p.Candidates[0].AgentID != "relay" || p.Candidates[0].Targets[0].Subnet != "2001:db8:1::/64" {
		t.Errorf("DHCPv6 leases: %+v", p)
	}
	// A card that also has IPv4 is woken on that, by any agent.
	both := wakeEP("both", "", false, now, nic("eth0", mac, "192.0.2.17/24", "2001:db8:1::17/64"))
	fleet = []wakeEndpoint{both, wakeEP("v4", "", true, now, nic("eth0", "aa:00:00:00:00:04", "192.0.2.30/24")),
		wakeEP("v6", "", true, now, nic6("eth0", "aa:00:00:00:00:05", true, "2001:db8:1::31/64"))}
	p = planWake([]wakeEndpoint{both}, fleet, nil, nil)[0]
	if len(p.Candidates) != 1 || p.Candidates[0].AgentID != "v4" || strings.Join(p.Subnets, ",") != "192.0.2.0/24" {
		t.Errorf("plan = %+v", p)
	}
}

func TestPlanWakeReadiness(t *testing.T) {
	now := time.Now()
	card := func(name, mac, armed string, addrs ...string) proto.NetworkInterfaceInfo {
		n := nic(name, mac, addrs...)
		n.WakeOnLAN = armed
		return n
	}
	const m1, m2 = "3c:52:82:1a:4e:07", "3c:52:82:1a:4e:08"
	for name, c := range map[string]struct {
		want   string
		ifaces []proto.NetworkInterfaceInfo
	}{
		"armed":                   {"yes", []proto.NetworkInterfaceInfo{card("eth0", m1, "yes", "192.0.2.17/24")}},
		"not armed":               {"no", []proto.NetworkInterfaceInfo{card("eth0", m1, "no", "192.0.2.17/24")}},
		"older agent or wireless": {"unknown", []proto.NetworkInterfaceInfo{card("eth0", m1, "", "192.0.2.17/24")}},
		"one of two armed":        {"yes", []proto.NetworkInterfaceInfo{card("eth0", m1, "no", "192.0.2.17/24"), card("eth1", m2, "yes", "198.51.100.17/24")}},
		"one of two unknown":      {"unknown", []proto.NetworkInterfaceInfo{card("eth0", m1, "no", "192.0.2.17/24"), card("eth1", m2, "unknown", "198.51.100.17/24")}},
		"below a bridge":          {"no", []proto.NetworkInterfaceInfo{card("eth0", m1, "no"), card("vmbr0", m1, "", "192.0.2.17/24")}},
	} {
		target := wakeEP("target", "", false, now, c.ifaces...)
		relay := wakeEP("relay", "", true, now, nic("eth0", "aa:00:00:00:00:01", "192.0.2.30/24"))
		p := planWake([]wakeEndpoint{target}, []wakeEndpoint{target, relay}, nil, nil)[0]
		if p.WakeReady != c.want || p.Status != "ready" {
			t.Errorf("%s: %q (%s), want %q and still woken", name, p.WakeReady, p.Status, c.want)
		}
	}
}

func nicVia(gateways []proto.GatewayInfo, name, mac string, addrs ...string) proto.NetworkInterfaceInfo {
	n := nic(name, mac, addrs...)
	n.Gateways = gateways
	return n
}

// Two places that both use 192.168.1.0/24 behind 192.168.1.1 are told apart
// by the router's MAC address.
func TestPlanWakePrefersTheSameRouter(t *testing.T) {
	now := time.Now()
	via := func(addr, mac string) []proto.GatewayInfo { return []proto.GatewayInfo{{Address: addr, MAC: mac}} }
	home, office := via("192.168.1.1", "3C-37-86-00-00-01"), via("192.168.1.1", "3c:37:86:00:00:02")
	ep := func(id, site string, ago int, gw []proto.GatewayInfo) wakeEndpoint {
		return wakeEP(id, site, true, now.Add(-time.Duration(ago)*time.Minute), nicVia(gw, "eth0", "aa:00:00:00:00:0"+string(rune('0'+ago)), "192.168.1.3"+string(rune('0'+ago))+"/24"))
	}
	plan := func(gw []proto.GatewayInfo, site string, relays ...wakeEndpoint) string {
		t.Helper()
		target := wakeEP("target", site, false, now.Add(-time.Hour), nicVia(gw, "eth0", "3c:52:82:1a:4e:07", "192.168.1.17/24"))
		p := planWake([]wakeEndpoint{target}, append([]wakeEndpoint{target}, relays...), nil, nil)[0]
		var out []string
		for _, c := range p.Candidates {
			out = append(out, strings.TrimSuffix(c.AgentID+":"+c.Gateway, ":"))
		}
		return strings.Join(out, " ")
	}
	relays := []wakeEndpoint{ep("elsewhere", "", 0, office), ep("oldagent", "", 1, nil), ep("nomac", "", 2, via("192.168.1.1", "")), ep("here", "", 3, home)}
	if got := plan(home, "", relays...); got != "here:same oldagent nomac elsewhere:different" {
		t.Errorf("no site set: %s", got)
	}
	// A target whose agent reports no gateway is ranked as before.
	if got := plan(nil, "", relays...); got != "elsewhere oldagent nomac here" {
		t.Errorf("an older target: %s", got)
	}
	// A site an operator set outranks a router that differs, which may have
	// been replaced since; the same router outranks the site.
	if got := plan(home, "hq", ep("a", "", 0, nil), ep("b", "hq", 1, office), ep("c", "", 2, home)); got != "c:same b:different a" {
		t.Errorf("with a site: %s", got)
	}
	// Two routers of one place, and one router with several addresses.
	if got := plan(home, "", ep("a", "", 0, via("192.168.1.2", "3c:37:86:00:00:09")), ep("b", "", 1, via("fe80::1", "3c:37:86:00:00:01"))); got != "b:same a" {
		t.Errorf("other addresses: %s", got)
	}
	// A virtual router's MAC address is the same at every place that uses it.
	vrrp := via("192.168.1.1", "00:00:5e:00:01:01")
	if got := plan(vrrp, "", ep("a", "", 0, vrrp), ep("b", "", 1, home)); got != "a b" {
		t.Errorf("a virtual router: %s", got)
	}
}
