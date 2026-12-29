package agent

import (
	"context"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestEthtoolWakeState(t *testing.T) {
	for _, c := range []struct {
		name               string
		supported, enabled uint32
		want               string
	}{
		{"Supports pumbg, Wake-on g", 0x2f, ethtoolWakeMagic, "yes"},
		{"Supports pumbgs, Wake-on s", 0x6f, ethtoolWakeMagicSecure, "yes"},
		{"Supports pumbg, Wake-on d", 0x2f, 0, "no"},
		{"Supports pumbg, Wake-on u", 0x2f, 1 << 1, "no"},
		{"supports nothing", 0, 0, "no"},
		{"contradicts itself", 0, 1, "unknown"},
	} {
		if got := ethtoolWakeState(c.supported, c.enabled); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// Shaped as winWakeReadyScript prints it, with the values Microsoft documents
// for MSFT_NetAdapterPowerManagementSettingData.
func TestParseWinWakeReady(t *testing.T) {
	got, err := parseWinWakeReady("\ufeff" + `[
{"Name":"Ethernet","TurnOff":"Enabled","Magic":"Enabled","Wake":true},
{"Name":"Numbers","TurnOff":"2","Magic":"2","Wake":true},
{"Name":"Magic off","TurnOff":"Enabled","Magic":"Disabled","Wake":true},
{"Name":"No magic","TurnOff":"Enabled","Magic":"Unsupported","Wake":true},
{"Name":"May not wake","TurnOff":"Enabled","Magic":"Enabled","Wake":false},
{"Name":"Undefined","TurnOff":"Disabled","Magic":"Disabled","Wake":true},
{"Name":"Half answer","TurnOff":"Enabled","Magic":"Enabled","Wake":null},
{"Name":"No settings","TurnOff":"","Magic":"","Wake":null}]`)
	want := map[string]string{"Ethernet": "yes", "Numbers": "yes", "Magic off": "no", "No magic": "no",
		"May not wake": "no", "Undefined": "unknown", "Half answer": "unknown", "No settings": "unknown"}
	if err != nil || !maps.Equal(got, want) {
		t.Errorf("got %v, %v", got, err)
	}
	if got, err := parseWinWakeReady("[]"); err != nil || got == nil || len(got) != 0 {
		t.Errorf("no adapters: %v, %v", got, err)
	}
	if _, err := parseWinWakeReady("Get-NetAdapter : Access denied"); err == nil {
		t.Error("an error message was read as an answer")
	}
}

func TestParsePmsetWomp(t *testing.T) {
	const laptop = `Battery Power:
 Sleep On Power Button 1
 womp                 0
 displaysleep         2
AC Power:
 Sleep On Power Button 1
 womp                 1
 networkoversleep     0
`
	for out, want := range map[string]string{
		laptop:                       "yes",
		"AC Power:\n womp      0\n":  "no",
		"AC Power:\n sleep     1\n":  "unknown",
		"Battery Power:\n womp  1\n": "unknown",
		"":                           "unknown",
	} {
		if got := parsePmsetWomp(out); got != want {
			t.Errorf("%q = %s, want %s", out, got, want)
		}
	}
}

func TestParseHardwarePorts(t *testing.T) {
	got := parseHardwarePorts(`
Hardware Port: Ethernet
Device: en0
Ethernet Address: 00:00:5e:00:53:01

Hardware Port: Wi-Fi
Device: en1
Ethernet Address: 00:00:5e:00:53:02

Hardware Port: Thunderbolt 1
Device: en2
Ethernet Address: 00:00:5e:00:53:03

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 00:00:5e:00:53:04

Hardware Port: USB 10/100/1000 LAN
Device: en7
Ethernet Address: 00:00:5e:00:53:05

VLAN Configurations
===================
`)
	if !slices.Equal(got, []string{"en0", "en7"}) {
		t.Errorf("wired devices %v", got)
	}
}

func TestAddWakeInfo(t *testing.T) {
	ifaces := []proto.NetworkInterfaceInfo{
		{Name: "eth0", Up: true, Addresses: []string{"192.0.2.4/24", "2001:db8:1::4/64"}},
		{Name: "eth1", Up: true, Addresses: []string{"fe80::1/64", "192.0.2.5/24"}},
		{Name: "eth2", Addresses: []string{"2001:db8:2::4/64"}},
		{Name: "tun0", Up: true, Addresses: []string{"2001:db8:3::4/64"}},
		{Name: "eth3", Up: true, Addresses: []string{"2001:db8:4::4/128"}},
	}
	addWakeInfo(ifaces, map[string]string{"eth0": "yes", "eth1": "unknown"},
		map[string]bool{"eth0": true, "eth1": true, "eth2": true, "eth3": true})
	for i, want := range []struct {
		armed string
		relay bool
	}{{"yes", true}, {"unknown", false}, {"", false}, {"", false}, {"", false}} {
		if ifaces[i].WakeOnLAN != want.armed || ifaces[i].WakeRelayIPv6 != want.relay {
			t.Errorf("%s = %q, relay %v; want %+v", ifaces[i].Name, ifaces[i].WakeOnLAN, ifaces[i].WakeRelayIPv6, want)
		}
	}
}

func TestWakeReadyCacheKeepsAnswersNotFailures(t *testing.T) {
	var c wakeReadyCache
	calls := 0
	fail := func(context.Context) (map[string]string, error) { calls++; return nil, errors.New("no WMI yet") }
	ok := func(context.Context) (map[string]string, error) { calls++; return map[string]string{"e": "no"}, nil }
	if c.get(t.Context(), fail) != nil || c.get(t.Context(), ok)["e"] != "no" || c.get(t.Context(), fail)["e"] != "no" || calls != 2 {
		t.Errorf("%d calls, last %v", calls, c.last)
	}
}
