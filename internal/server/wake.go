package server

// Wake-on-LAN planning: which online endpoints can wake which sleeping
// ones. Kept free of the store and the bus so it can be tested on its own;
// wake_api.go feeds it and carries the plan out.
//
// A sleeping machine can be woken only by a broadcast on its own network
// segment, and the server is rarely on it. So, for each target, the plan
// looks for endpoints that are online on the same network (the same
// network address and prefix length, as both last reported them) and asks
// a few of them to send the magic packet. Ranking, best first:
//
//  1. a relay that has the target's MAC in its own neighbour (ARP) table:
//     it has seen the machine on the wire, which is the strongest sign the
//     two really share a segment and not just a private address range;
//  2. a relay behind the same router, known by its MAC address, since
//     192.168.1.0/24 at one office is not 192.168.1.0/24 at another
//     (wake_place.go);
//  3. a relay at the same site;
//  4. a relay that is not known to be behind another router. One that is
//     stays in the list, last: the router may have been replaced since the
//     sleeping endpoint last reported;
//  5. the relay heard from most recently.
//
// A card with no IPv4 network is matched on its IPv6 ones the same way, and
// only with relays whose agent reports that it can send there.
//
// Host-only networks (container bridges, hypervisor NAT, VPN tunnels) are
// left out on both sides: two laptops both running Docker share
// 172.17.0.0/16 without sharing anything.

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/wol"
)

const (
	wakeDefaultRelays = 2
	wakeMaxRelays     = 5
	wakeDefaultWait   = 10 * time.Minute
	wakeMaxWait       = 60 * time.Minute
	wakeMaxTargets    = 1000
)

// wakeNIC is one network an endpoint reported, with the card's MAC.
type wakeNIC struct {
	Interface string
	MAC       string // normalised, "" when the interface reported none
	Prefix    netip.Prefix
	// CanRelay: this endpoint can send a wake here. Any agent can on IPv4
	// (or says it is too old when asked); on IPv6 only one that said so.
	CanRelay bool
	// Armed is whether the card wakes on a magic packet: proto.WakeArmed,
	// WakeNotArmed or WakeArmedUnknown.
	Armed string
	// Gateways is the interface's routers that can be told apart, address
	// to MAC address.
	Gateways map[string]string
}

// wakeEndpoint is what the planner knows about one endpoint.
type wakeEndpoint struct {
	AgentID       string
	Hostname      string
	Site          string
	Online        bool
	Managed       bool
	LastHeartbeat time.Time
	// HasInventory is false when no network snapshot was ever stored.
	HasInventory bool
	NICs         []wakeNIC
}

// wakeCandidate is one relay able to wake a target, with what it would send.
type wakeCandidate struct {
	AgentID  string
	Hostname string
	Targets  []proto.WakeTarget
	// SeenMAC, SameSite and Gateway are the ranking reasons, shown to
	// operators. Gateway is gatewaySame, gatewayDifferent or "" for unknown.
	SeenMAC  bool
	SameSite bool
	Gateway  string
	lastSeen time.Time
}

// wakePlanTarget is the plan for one target.
type wakePlanTarget struct {
	AgentID  string
	Hostname string
	Status   string // already_online | no_relay | ready
	Reason   string
	MACs     []string
	Subnets  []string
	// Candidates are every usable relay, best first; the dispatcher uses
	// the first few and falls back to the rest.
	Candidates []wakeCandidate
	// Wakeable is the (MAC, subnet) pairs the server fallback can send to:
	// IPv4 only, since a directed broadcast is all it has.
	Wakeable []proto.WakeTarget
	// WakeReady is whether the endpoint's cards are armed for a magic
	// packet: "yes" when one is, "no" when it said none is, else "unknown".
	WakeReady string
}

// virtualIfacePrefixes are interface names that are host-only networks.
var virtualIfacePrefixes = []string{
	"docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "cni", "flannel", "cali", "weave", "kube",
	"lxc", "lxd", "podman", "tun", "tap", "wg", "utun", "zt", "tailscale", "ham", "ppp", "ipsec", "gif", "stf",
	"llw", "awdl", "anpi", "bridge100",
}

func isVirtualIface(name string) bool {
	n := strings.ToLower(name)
	for _, p := range virtualIfacePrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	// Windows names its Hyper-V/WSL switches "vEthernet (...)" and VPN
	// adapters by product; the common ones say so.
	return strings.HasPrefix(n, "vethernet") || strings.Contains(n, "virtual") || strings.Contains(n, "vpn") ||
		strings.Contains(n, "loopback") || n == "lo" || strings.HasPrefix(n, "lo0")
}

// wakeArmedByMAC is each card's answer by its address. A bridge, bond or
// VLAN carries the address of the card below it, which is the one that
// reports; cards sharing an address are armed when any of them is.
func wakeArmedByMAC(ifaces []proto.NetworkInterfaceInfo) map[string]string {
	out := map[string]string{}
	for _, ifc := range ifaces {
		m, err := wol.ParseMAC(ifc.MAC)
		if err != nil || ifc.WakeOnLAN == "" {
			continue
		}
		answers := []string{ifc.WakeOnLAN}
		if prev := out[m.String()]; prev != "" {
			answers = append(answers, prev)
		}
		out[m.String()] = combineArmed(answers)
	}
	return out
}

// combineArmed is yes when any answer is, no only when every one is.
func combineArmed(answers []string) string {
	no := 0
	for _, a := range answers {
		switch a {
		case proto.WakeArmed:
			return proto.WakeArmed
		case proto.WakeNotArmed:
			no++
		}
	}
	if no > 0 && no == len(answers) {
		return proto.WakeNotArmed
	}
	return proto.WakeArmedUnknown
}

// wakeTargetNICs is what a sleeping endpoint can be woken through: a card's
// IPv4 networks, or its IPv6 ones when it has no other. A card with both is
// reached on IPv4, which every relay can do.
func wakeTargetNICs(nics []wakeNIC) []wakeNIC {
	v4 := map[string]bool{}
	for _, n := range nics {
		if n.Prefix.Addr().Is4() {
			v4[n.MAC] = true
		}
	}
	var out []wakeNIC
	for _, n := range nics {
		if n.Prefix.Addr().Is4() || !v4[n.MAC] {
			out = append(out, n)
		}
	}
	return out
}

// wakeNICsFromSnapshot reads the networks out of a network sensor snapshot,
// skipping host-only, loopback and link-local ones. A single address, as an
// IPv6 lease is (/128), names no network: OnLink does.
func wakeNICsFromSnapshot(ifaces []proto.NetworkInterfaceInfo) []wakeNIC {
	var out []wakeNIC
	seen := map[string]bool{}
	armed := wakeArmedByMAC(ifaces)
	for _, ifc := range ifaces {
		if isVirtualIface(ifc.Name) {
			continue
		}
		mac := ""
		if m, err := wol.ParseMAC(ifc.MAC); err == nil {
			mac = m.String()
		}
		gateways := gatewayIdentity(ifc.Gateways)
		for _, a := range slices.Concat(ifc.Addresses, ifc.OnLink) {
			p, err := netip.ParsePrefix(a)
			if err != nil {
				continue
			}
			addr := p.Addr().Unmap()
			if !addr.IsGlobalUnicast() || p.Bits() < 8 || p.Bits() > addr.BitLen()-2 {
				continue
			}
			pfx := netip.PrefixFrom(addr, p.Bits()).Masked()
			key := mac + "|" + pfx.String()
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, wakeNIC{Interface: ifc.Name, MAC: mac, Prefix: pfx,
				CanRelay: addr.Is4() || ifc.WakeRelayIPv6, Armed: combineArmed([]string{armed[mac]}), Gateways: gateways})
		}
	}
	return out
}

// planWake decides, for every target, whether and how it can be woken.
// fleet is every endpoint the server knows (targets included); inScope,
// when not nil, is the set the requester may use as relays; neighbors maps
// an endpoint to the MACs in its ARP/NDP table.
func planWake(targets []wakeEndpoint, fleet []wakeEndpoint, inScope map[string]bool, neighbors map[string]map[string]bool) []wakePlanTarget {
	// Index every online-or-not endpoint by network, for relay lookup and
	// for explaining an empty result.
	type member struct {
		ep  *wakeEndpoint
		nic wakeNIC
	}
	byNet := map[netip.Prefix][]member{}
	for i := range fleet {
		ep := &fleet[i]
		for _, nic := range ep.NICs {
			byNet[nic.Prefix] = append(byNet[nic.Prefix], member{ep, nic})
		}
	}
	out := make([]wakePlanTarget, 0, len(targets))
	for _, t := range targets {
		p := wakePlanTarget{AgentID: t.AgentID, Hostname: t.Hostname, WakeReady: proto.WakeArmedUnknown}
		nics := wakeTargetNICs(t.NICs)
		for _, nic := range nics {
			if nic.MAC != "" && !containsString(p.MACs, nic.MAC) {
				p.MACs = append(p.MACs, nic.MAC)
			}
			if !containsString(p.Subnets, nic.Prefix.String()) {
				p.Subnets = append(p.Subnets, nic.Prefix.String())
			}
		}
		switch {
		case t.Online:
			p.Status, p.Reason = "already_online", "the endpoint is online"
			out = append(out, p)
			continue
		case !t.HasInventory:
			p.Status, p.Reason = "no_relay", "no network inventory has been reported for this endpoint, so its MAC address and subnet are unknown"
			out = append(out, p)
			continue
		}
		var wakeable []wakeNIC
		var armed []string
		for _, nic := range nics {
			if nic.MAC != "" {
				wakeable = append(wakeable, nic)
				armed = append(armed, nic.Armed)
			}
		}
		p.WakeReady = combineArmed(armed)
		if len(wakeable) == 0 {
			p.Status, p.Reason = "no_relay", "its last network inventory has no network with a MAC address (only virtual, loopback or link-local interfaces)"
			out = append(out, p)
			continue
		}
		for _, nic := range wakeable {
			if nic.Prefix.Addr().Is4() {
				p.Wakeable = append(p.Wakeable, proto.WakeTarget{MAC: nic.MAC, Subnet: nic.Prefix.String()})
			}
		}
		cands := map[string]*wakeCandidate{}
		var why []string
		for _, nic := range wakeable {
			total, online, outside, unable := 0, 0, 0, 0
			for _, m := range byNet[nic.Prefix] {
				if m.ep.AgentID == t.AgentID {
					continue
				}
				total++
				if !m.ep.Online || !m.ep.Managed {
					continue
				}
				online++
				if inScope != nil && !inScope[m.ep.AgentID] {
					outside++
					continue
				}
				if !m.nic.CanRelay {
					unable++
					continue
				}
				c := cands[m.ep.AgentID]
				if c == nil {
					c = &wakeCandidate{AgentID: m.ep.AgentID, Hostname: m.ep.Hostname, lastSeen: m.ep.LastHeartbeat,
						SameSite: t.Site != "" && m.ep.Site == t.Site}
					cands[m.ep.AgentID] = c
				}
				if neighbors[m.ep.AgentID][nic.MAC] {
					c.SeenMAC = true
				}
				// Behind the same router on any shared network is enough.
				if g := compareGateways(nic.Gateways, m.nic.Gateways); g != "" && c.Gateway != gatewaySame {
					c.Gateway = g
				}
				wt := proto.WakeTarget{MAC: nic.MAC, Subnet: nic.Prefix.String()}
				if !containsWakeTarget(c.Targets, wt) {
					c.Targets = append(c.Targets, wt)
				}
			}
			switch {
			case total == 0:
				why = append(why, fmt.Sprintf("no other endpoint has reported an address on %s", nic.Prefix))
			case online == 0:
				why = append(why, fmt.Sprintf("the %d other endpoint(s) on %s are all offline", total, nic.Prefix))
			case online == outside:
				why = append(why, fmt.Sprintf("the %d online endpoint(s) on %s are outside your management rights", online, nic.Prefix))
			case online == outside+unable:
				why = append(why, fmt.Sprintf("the %d online endpoint(s) you manage on %s cannot wake an IPv6 network, which needs a newer agent", unable, nic.Prefix))
			}
		}
		if len(cands) == 0 {
			p.Status = "no_relay"
			p.Reason = "no online endpoint shares its network: " + strings.Join(why, "; ")
			out = append(out, p)
			continue
		}
		for _, c := range cands {
			p.Candidates = append(p.Candidates, *c)
		}
		sort.Slice(p.Candidates, func(i, j int) bool {
			a, b := p.Candidates[i], p.Candidates[j]
			if a.SeenMAC != b.SeenMAC {
				return a.SeenMAC
			}
			if x, y := a.Gateway == gatewaySame, b.Gateway == gatewaySame; x != y {
				return x
			}
			if a.SameSite != b.SameSite {
				return a.SameSite
			}
			if x, y := a.Gateway == gatewayDifferent, b.Gateway == gatewayDifferent; x != y {
				return y
			}
			if !a.lastSeen.Equal(b.lastSeen) {
				return a.lastSeen.After(b.lastSeen)
			}
			return a.Hostname+a.AgentID < b.Hostname+b.AgentID
		})
		p.Status = "ready"
		out = append(out, p)
	}
	return out
}

func containsWakeTarget(list []proto.WakeTarget, t proto.WakeTarget) bool {
	for _, x := range list {
		if x.MAC == t.MAC && x.Subnet == t.Subnet {
			return true
		}
	}
	return false
}
