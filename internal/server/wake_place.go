package server

import (
	"slices"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/wol"
)

// Whether two endpoints with the same private network address are at the
// same place, judged by the router each one goes through. Its address does
// not tell (192.168.1.1 is everywhere); its MAC address does.

const (
	gatewaySame      = "same"
	gatewayDifferent = "different"
)

// sharedGatewayMACs begin the addresses that many separate networks have in
// common, so they say nothing about the place: virtual routers (VRRP and
// CARP, HSRP, GLBP), and the NAT routers of hypervisors and clouds.
var sharedGatewayMACs = []string{
	"00:00:5e:00:01:", "00:00:5e:00:02:", // VRRP, CARP
	"00:00:0c:07:ac:", "00:00:0c:9f:f", "00:05:73:a0:", // HSRP
	"00:07:b4:",         // GLBP
	"52:54:00:12:35:",   // VirtualBox NAT
	"52:55:0a:00:",      // QEMU user networking
	"00:1c:42:00:00:18", // Parallels shared network
	"02:50:56:56:44:52", // NSX distributed router
	"12:34:56:78:9a:bc", // Azure virtual networks
}

// gatewayIdentity is an interface's gateways by address, those whose MAC
// address was known and belongs to one router.
func gatewayIdentity(list []proto.GatewayInfo) map[string]string {
	var out map[string]string
	for _, g := range list {
		m, err := wol.ParseMAC(g.MAC)
		if err != nil {
			continue
		}
		mac := m.String()
		if slices.ContainsFunc(sharedGatewayMACs, func(p string) bool { return strings.HasPrefix(mac, p) }) {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[g.Address] = mac
	}
	return out
}

// compareGateways is "same" when both go through one router, "different"
// when one address is two routers, and "" when that cannot be told: an older
// agent, no gateway, or a MAC address that was not known.
func compareGateways(a, b map[string]string) string {
	different := false
	for addr, mac := range a {
		for _, other := range b {
			if mac == other {
				return gatewaySame
			}
		}
		if other, ok := b[addr]; ok && other != mac {
			different = true
		}
	}
	if different {
		return gatewayDifferent
	}
	return ""
}
