package server

import (
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestUsefulDeviceName(t *testing.T) {
	for name, want := range map[string]bool{
		"iPhone": true, "Living-room.lan": true, "USW-Flex-Mini": true,
		"0017886c54c1": false, "0017886c54c1.lan": false, "10.0.0.5": false, "": false, "5.0.0.10.in-addr.arpa": false,
	} {
		if got := usefulDeviceName(name); got != want {
			t.Errorf("%q: got %v", name, got)
		}
	}
}

func TestRandomizedMAC(t *testing.T) {
	for mac, want := range map[string]bool{"2a:70:4e:85:41:62": true, "76:7b:22:af:16:05": true, "28:70:4e:c5:b9:a5": false, "50:de:06:60:5d:c9": false} {
		if randomizedMAC(mac) != want {
			t.Errorf("%s: want %v", mac, want)
		}
	}
}

func TestVendorFallsBackToRegistry(t *testing.T) {
	if vendorForMAC("bc:24:11:00:00:01") != "Proxmox" {
		t.Error("the short built-in name should win")
	}
	if vendorForMAC("28:70:4e:c5:b9:a5") != "Ubiquiti" {
		t.Error("the IEEE registry should name prefixes the built-in table lacks")
	}
	if vendorForMAC("2a:70:4e:85:41:62") != "randomized MAC" {
		t.Error("randomized MACs are labelled as such")
	}
}

func TestHostInternalNeighbors(t *testing.T) {
	for _, c := range []struct {
		n    proto.NeighborInfo
		want bool
	}{
		{proto.NeighborInfo{IP: "172.18.0.2", MAC: "e6:e4:4a:17:df:d4", Interface: "br-a9293e729f67"}, true},
		{proto.NeighborInfo{IP: "172.17.0.2", MAC: "02:42:ac:11:00:02"}, true},
		{proto.NeighborInfo{IP: "10.0.0.1", MAC: "2a:70:4e:85:41:62", Interface: "vmbr0"}, false},
		{proto.NeighborInfo{IP: "10.0.0.1", MAC: "2a:70:4e:85:41:62", Interface: "eth0"}, false},
	} {
		if got := hostInternalNeighbor(c.n); got != c.want {
			t.Errorf("%+v: got %v", c.n, got)
		}
	}
}

// An endpoint that is off keeps its last neighbour table. The address in it
// may be somebody else's by now.
// Agents from 1.27.0 report IPv6 neighbours too. They must not announce every
// device of the network as new, nor take the place of the address shown.
func TestDiscoverLeavesIPv6Neighbours(t *testing.T) {
	now := time.Now()
	got := mergeNeighborTables([]store.AgentSensorRow{
		{AgentID: "new", Hostname: "new", CollectedAt: now, Data: []byte(`[{"ip":"2001:db8::5","mac":"00:11:22:33:44:55"},{"ip":"fe80::9","mac":"00:11:22:33:44:99"}]`)},
		{AgentID: "old", Hostname: "old", CollectedAt: now.Add(-time.Hour), Data: []byte(`[{"ip":"192.0.2.5","mac":"00:11:22:33:44:55"}]`)},
	}, nil, nil, func(_ store.AgentSensorRow, err error) { t.Error(err) })
	if len(got) != 1 || got[0].IP != "192.0.2.5" {
		t.Errorf("devices: %+v", got)
	}
}

func TestDiscoverTrustsTheNewestTable(t *testing.T) {
	now := time.Now()
	row := func(host string, age time.Duration, neighbors string) store.AgentSensorRow {
		return store.AgentSensorRow{AgentID: host, Hostname: host, CollectedAt: now.Add(-age), Data: []byte(neighbors)}
	}
	const camera, laptop = "00:11:22:33:44:55", "00:11:22:33:44:66"
	got := map[string]discoveredHost{}
	for _, h := range mergeNeighborTables([]store.AgentSensorRow{
		row("away", 60*24*time.Hour, `[{"ip":"192.0.2.50","mac":"`+camera+`"},{"ip":"192.0.2.9","mac":"00:11:22:33:44:77"}]`),
		row("here", time.Minute, `[{"ip":"192.0.2.60","mac":"`+camera+`"},{"ip":"192.0.2.50","mac":"`+laptop+`"}]`),
		row("near", time.Hour, `[{"ip":"192.0.2.51","mac":"`+laptop+`"}]`),
	}, map[string]string{"192.0.2.50": "agt-laptop"}, map[string]string{"agt-laptop": "laptop"}, func(_ store.AgentSensorRow, err error) { t.Error(err) }) {
		got[h.MAC] = h
	}
	if h := got[camera]; h.Managed || h.IP != "192.0.2.60" || h.SeenCount != 2 || !h.LastSeen.Equal(now.Add(-time.Minute)) {
		t.Errorf("the camera, which moved, reads %+v", h)
	}
	if h := got[laptop]; !h.Managed || h.Hostname != "laptop" || h.IP != "192.0.2.50" {
		t.Errorf("the laptop reads %+v", h)
	}
	if h := got["00:11:22:33:44:77"]; h.IP != "192.0.2.9" {
		t.Errorf("a device only an old table lists reads %+v", h)
	}
}
