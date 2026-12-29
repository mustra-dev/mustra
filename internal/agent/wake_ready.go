package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Whether a wired network card is armed for a magic packet, reported with
// the network sensor so the server can say so before waking an endpoint.
// Only what the operating system states plainly becomes yes or no; anything
// else is unknown, because a wrong "no" would have an operator chasing a
// setting that is fine. The per-OS files list the wired cards; the parsing
// is here, so every platform's is tested on every platform.

// wakeReadyMaxAge is how long an answer that takes a child process is
// reused: the setting changes when somebody changes it, and the sensor runs
// every few minutes.
const wakeReadyMaxAge = time.Hour

// wakeReadyCache keeps the last answer on platforms where asking is slow.
type wakeReadyCache struct {
	mu   sync.Mutex
	at   time.Time
	last map[string]string
}

func (c *wakeReadyCache) get(ctx context.Context, read func(context.Context) (map[string]string, error)) map[string]string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.last != nil && time.Since(c.at) < wakeReadyMaxAge {
		return c.last
	}
	m, err := read(ctx)
	if err != nil || m == nil {
		// Not kept: a machine still booting should not answer unknown for
		// an hour.
		return nil
	}
	c.last, c.at = m, time.Now()
	return m
}

// addWakeInfo fills in what the network sensor says about Wake-on-LAN:
// whether each wired card is armed (ready, by interface name), and which
// interfaces this agent can relay an IPv6 wake from.
func addWakeInfo(ifaces []proto.NetworkInterfaceInfo, ready map[string]string, multicast map[string]bool) {
	for i := range ifaces {
		ifc := &ifaces[i]
		ifc.WakeOnLAN = ready[ifc.Name]
		if !ifc.Up || !multicast[ifc.Name] {
			continue
		}
		ifc.WakeRelayIPv6 = len(ifc.OnLink) > 0
		for _, a := range ifc.Addresses {
			if p, ok := parsePrefix(a); ok && wakeIPv6(p) {
				ifc.WakeRelayIPv6 = true
				break
			}
		}
	}
}

// The ETHTOOL_GWOL bits (linux/ethtool.h): what `ethtool` prints as g, a
// magic packet, and s, a magic packet with a SecureOn password.
const (
	ethtoolWakeMagic       = 1 << 5
	ethtoolWakeMagicSecure = 1 << 6
)

func ethtoolWakeState(supported, enabled uint32) string {
	const magic = ethtoolWakeMagic | ethtoolWakeMagicSecure
	switch {
	case enabled&magic != 0:
		return proto.WakeArmed
	case supported == 0 && enabled != 0:
		return proto.WakeArmedUnknown // a driver contradicting itself
	default:
		return proto.WakeNotArmed
	}
}

// winWakeAdapter is one wired adapter as winWakeReadyScript prints it.
type winWakeAdapter struct {
	Name string `json:"Name"`
	// TurnOff and Magic are MSFT_NetAdapterPowerManagementSettingData's
	// AllowComputerToTurnOffDevice and WakeOnMagicPacket; empty when the
	// adapter has no such settings.
	TurnOff string `json:"TurnOff"`
	Magic   string `json:"Magic"`
	// Wake is the device's "Allow this device to wake the computer"
	// (MSPower_DeviceWakeEnable); nil when Windows does not say.
	Wake *bool `json:"Wake"`
}

// winWakeReadyScript lists the wired physical adapters (interface type 6,
// Ethernet, on an 802.3 or unstated medium, which leaves out Bluetooth) with
// their power settings. One WMI query per class, matched here, because a
// query per adapter takes seconds each.
const winWakeReadyScript = `$ErrorActionPreference = 'Stop'
$pm = @(Get-NetAdapterPowerManagement -Name '*' -ErrorAction SilentlyContinue)
$wk = @(Get-CimInstance -Namespace root/wmi -ClassName MSPower_DeviceWakeEnable -ErrorAction SilentlyContinue)
$out = @(Get-NetAdapter -Physical | Where-Object { $_.InterfaceType -eq 6 -and @(0, 14) -contains [int]$_.CimInstanceProperties['NdisPhysicalMedium'].Value } | ForEach-Object {
  $a = $_
  $p = $pm | Where-Object { $_.InterfaceDescription -eq $a.InterfaceDescription } | Select-Object -First 1
  $w = $wk | Where-Object { $a.PnPDeviceID -and $_.InstanceName -and $_.InstanceName.StartsWith($a.PnPDeviceID + '_', [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
  [pscustomobject]@{ Name = "$($a.Name)"; TurnOff = "$($p.AllowComputerToTurnOffDevice)"; Magic = "$($p.WakeOnMagicPacket)"
    Wake = $(if ($w) { [bool]$w.Enable } else { $null }) }
})
[Console]::OutputEncoding = [Text.Encoding]::UTF8
ConvertTo-Json -Compress -InputObject $out`

func parseWinWakeReady(out string) (map[string]string, error) {
	var list []winWakeAdapter
	if err := json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(out), "\ufeff")), &list); err != nil {
		return nil, fmt.Errorf("reading the adapters' power settings: %w", err)
	}
	ready := map[string]string{}
	for _, a := range list {
		ready[a.Name] = a.state()
	}
	return ready, nil
}

// state follows Microsoft's description of the class: unless
// AllowComputerToTurnOffDevice is Enabled, its other values are undefined,
// so they are not read as an answer then.
func (a winWakeAdapter) state() string {
	setting := func(v, name, number string) bool { return strings.EqualFold(v, name) || v == number }
	switch {
	case a.Wake != nil && !*a.Wake:
		return proto.WakeNotArmed
	case !setting(a.TurnOff, "Enabled", "2"):
		return proto.WakeArmedUnknown
	case setting(a.Magic, "Disabled", "1"), setting(a.Magic, "Unsupported", "0"):
		return proto.WakeNotArmed
	case setting(a.Magic, "Enabled", "2") && a.Wake != nil:
		return proto.WakeArmed
	default:
		return proto.WakeArmedUnknown
	}
}

// parsePmsetWomp reads `pmset -g custom`: "wake on ethernet magic packet"
// in the settings for mains power, which is what waking a Mac needs. The
// setting is the machine's, not one card's.
func parsePmsetWomp(out string) string {
	ac := false
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, " ") && strings.HasSuffix(strings.TrimSpace(line), ":") {
			ac = strings.TrimSpace(line) == "AC Power:"
			continue
		}
		f := strings.Fields(line)
		if !ac || len(f) != 2 || f[0] != "womp" {
			continue
		}
		switch f[1] {
		case "1":
			return proto.WakeArmed
		case "0":
			return proto.WakeNotArmed
		}
	}
	return proto.WakeArmedUnknown
}

// parseHardwarePorts lists the devices of a Mac's wired Ethernet ports from
// `networksetup -listallhardwareports`. A bare "Thunderbolt 1" is a port for
// any device, not a network card, and the bridge is built from those.
func parseHardwarePorts(out string) []string {
	var devices []string
	port := ""
	for _, line := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Hardware Port":
			port = v
		case "Device":
			p := strings.ToLower(port)
			if v != "" && (strings.Contains(p, "ethernet") || strings.Contains(p, "lan")) &&
				!strings.Contains(p, "wlan") && !strings.Contains(p, "bridge") {
				devices = append(devices, v)
			}
			port = ""
		}
	}
	return devices
}
