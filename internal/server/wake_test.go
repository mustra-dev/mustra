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
		"nomac":     {"no_relay", "no IPv4 network with a MAC"},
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
