package agent

import (
	"context"
	"encoding/hex"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// A DHCPv6 lease gives an address alone (/128): which network it is on is
// said by the router's announcements, and ends up in the routing table as a
// prefix that is reached without a router.

// maxOnLink bounds what one interface reports.
const maxOnLink = 8

// linkPrefix is one IPv6 network reached directly on an interface.
type linkPrefix struct {
	iface  string
	prefix netip.Prefix
}

func onLinkPrefixes(ctx context.Context) []linkPrefix {
	switch runtime.GOOS {
	case "linux":
		raw, _ := os.ReadFile("/proc/net/ipv6_route")
		return parseProcOnLink6(string(raw))
	case "darwin", "freebsd":
		out, err := exec.CommandContext(ctx, "netstat", "-rn", "-f", "inet6").Output()
		if err != nil {
			return nil
		}
		return parseNetstatOnLink6(string(out))
	}
	return adapterOnLink6()
}

// usableOnLink leaves out what names no network: a single address, link-local
// and multicast ranges, and the default route.
func usableOnLink(p netip.Prefix) bool { return wakeIPv6(p) && p.Bits() >= 8 && p.Masked() == p }

// rtfReject marks a route Linux keeps to refuse a destination.
const rtfReject = 0x200

// parseProcOnLink6 reads /proc/net/ipv6_route (see parseProcRoute6).
func parseProcOnLink6(raw string) []linkPrefix {
	var out []linkPrefix
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		dst, err := hex.DecodeString(f[0])
		bits, err2 := strconv.ParseUint(f[1], 16, 8)
		flags, err3 := strconv.ParseUint(f[8], 16, 32)
		if err != nil || err2 != nil || err3 != nil || len(dst) != 16 || flags&(rtfGateway|rtfReject) != 0 {
			continue
		}
		if p := netip.PrefixFrom(netip.AddrFrom16([16]byte(dst)), int(bits)); p.IsValid() && usableOnLink(p) {
			out = append(out, linkPrefix{f[9], p})
		}
	}
	return out
}

// parseNetstatOnLink6 reads `netstat -rn -f inet6` on macOS and FreeBSD (see
// parseNetstatRoutes). A network on the link goes to link#N, not a router.
func parseNetstatOnLink6(raw string) []linkPrefix {
	var out []linkPrefix
	flagsCol, ifaceCol := -1, -1
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == "Destination" {
			flagsCol, ifaceCol = slices.Index(f, "Flags"), slices.Index(f, "Netif")
			continue
		}
		if flagsCol < 0 || ifaceCol < 0 || len(f) <= max(flagsCol, ifaceCol) || !strings.HasPrefix(f[1], "link#") || strings.ContainsAny(f[flagsCol], "GRB") {
			continue
		}
		if p, err := netip.ParsePrefix(f[0]); err == nil && usableOnLink(p) {
			out = append(out, linkPrefix{f[ifaceCol], p})
		}
	}
	return out
}

// loneNetworks is the networks of addresses that came without one: for each
// single address, the narrowest prefix on its interface that contains it.
func loneNetworks(iface string, addrs []netip.Prefix, links []linkPrefix) []netip.Prefix {
	var out []netip.Prefix
	for _, a := range addrs {
		if !a.Addr().Is6() || a.Addr().Is4In6() || !a.Addr().IsGlobalUnicast() || a.Bits() != 128 {
			continue
		}
		var best netip.Prefix
		for _, l := range links {
			if l.iface == iface && l.prefix.Contains(a.Addr()) && (!best.IsValid() || l.prefix.Bits() > best.Bits()) {
				best = l.prefix
			}
		}
		if best.IsValid() && !slices.Contains(out, best) && len(out) < maxOnLink {
			out = append(out, best)
		}
	}
	return out
}

// addOnLink fills in NetworkInterfaceInfo.OnLink.
func addOnLink(ifaces []proto.NetworkInterfaceInfo, links func() []linkPrefix) {
	var known []linkPrefix
	read := false
	for i := range ifaces {
		var addrs []netip.Prefix
		for _, a := range ifaces[i].Addresses {
			if p, err := netip.ParsePrefix(a); err == nil && p.Addr().Is6() && p.Bits() == 128 && p.Addr().IsGlobalUnicast() {
				addrs = append(addrs, p)
			}
		}
		if len(addrs) == 0 {
			continue
		}
		if !read { // most machines have no such address: the table is not read
			known, read = links(), true
		}
		for _, p := range loneNetworks(ifaces[i].Name, addrs, known) {
			ifaces[i].OnLink = append(ifaces[i].OnLink, p.String())
		}
	}
}
