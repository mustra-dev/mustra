package agent

import (
	"context"
	"encoding/binary"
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

// The default gateways of each interface, with the MAC address the neighbour
// table already holds for each. The address alone does not name a network:
// 192.168.1.1 is the router in very many places. Nothing is sent to find a
// MAC; one that is not in the table is left out.

// maxGateways bounds what one interface reports.
const maxGateways = 8

// gatewayRoute is one default route: who it goes through, on which interface.
type gatewayRoute struct {
	iface string
	addr  netip.Addr // without a zone
	mac   string     // where the system says it with the route
}

// addGateways fills in the gateways of the interfaces that have one.
func addGateways(ctx context.Context, ifaces []proto.NetworkInterfaceInfo) {
	routes := defaultRoutes(ctx)
	if len(routes) == 0 {
		return
	}
	table, _ := neighborTable(ctx)
	attachGateways(ifaces, routes, table)
}

func attachGateways(ifaces []proto.NetworkInterfaceInfo, routes []gatewayRoute, table string) {
	for i := range ifaces {
		for _, r := range routes {
			g := proto.GatewayInfo{Address: r.addr.String()}
			if r.iface != ifaces[i].Name || len(ifaces[i].Gateways) >= maxGateways ||
				slices.ContainsFunc(ifaces[i].Gateways, func(x proto.GatewayInfo) bool { return x.Address == g.Address }) {
				continue
			}
			if g.MAC = normalizeMAC(r.mac); g.MAC == "" || notADevice("", g.MAC) {
				g.MAC = gatewayMAC(table, r)
			}
			ifaces[i].Gateways = append(ifaces[i].Gateways, g)
		}
	}
}

func defaultRoutes(ctx context.Context) []gatewayRoute {
	switch runtime.GOOS {
	case "linux":
		v4, _ := os.ReadFile("/proc/net/route")
		v6, _ := os.ReadFile("/proc/net/ipv6_route")
		return append(parseProcRoute(string(v4)), parseProcRoute6(string(v6))...)
	case "darwin", "freebsd":
		out, err := exec.CommandContext(ctx, "netstat", "-rn").Output()
		if err != nil {
			return nil
		}
		return parseNetstatRoutes(string(out))
	}
	return adapterGateways()
}

// usableGateway leaves out what is not a router's address, such as the bare
// fe80:: macOS lists for a tunnel.
func usableGateway(a netip.Addr) bool {
	if !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLoopback() {
		return false
	}
	return a.WithZone("") != netip.MustParseAddr("fe80::")
}

const rtfGateway = 0x2

// parseProcRoute reads /proc/net/route, whose addresses are the 32-bit
// values as the CPU holds them: little-endian on both architectures built.
func parseProcRoute(raw string) []gatewayRoute {
	var out []gatewayRoute
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(f[3], 16, 32)
		gw, err2 := strconv.ParseUint(f[2], 16, 32)
		if err != nil || err2 != nil || flags&rtfGateway == 0 {
			continue
		}
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(gw))
		if a := netip.AddrFrom4(b); usableGateway(a) {
			out = append(out, gatewayRoute{iface: f[0], addr: a})
		}
	}
	return out
}

// parseProcRoute6 reads /proc/net/ipv6_route: destination, prefix length,
// source, its length, next hop, metric, counters, flags, interface.
func parseProcRoute6(raw string) []gatewayRoute {
	var out []gatewayRoute
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[1] != "00" || strings.Trim(f[0], "0") != "" {
			continue
		}
		flags, err := strconv.ParseUint(f[8], 16, 32)
		b, err2 := hex.DecodeString(f[4])
		if err != nil || err2 != nil || len(b) != 16 || flags&rtfGateway == 0 {
			continue
		}
		if a := netip.AddrFrom16([16]byte(b)); usableGateway(a) {
			out = append(out, gatewayRoute{iface: f[9], addr: a.Unmap()})
		}
	}
	return out
}

// parseNetstatRoutes reads `netstat -rn` on macOS and FreeBSD. The columns
// between Flags and Netif differ between versions, so they are counted from
// the header; Expire, after Netif, is often empty.
func parseNetstatRoutes(raw string) []gatewayRoute {
	var out []gatewayRoute
	flagsCol, ifaceCol := -1, -1
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && f[0] == "Destination" {
			flagsCol, ifaceCol = slices.Index(f, "Flags"), slices.Index(f, "Netif")
			continue
		}
		if flagsCol < 0 || ifaceCol < 0 || len(f) <= max(flagsCol, ifaceCol) || f[0] != "default" || !strings.Contains(f[flagsCol], "G") {
			continue
		}
		a, err := netip.ParseAddr(f[1])
		if err != nil || !usableGateway(a) { // link#18 is a route without a router
			continue
		}
		out = append(out, gatewayRoute{iface: f[ifaceCol], addr: a.WithZone("")})
	}
	return out
}

// gatewayMAC finds a router in the neighbour table's text (ip neigh, arp,
// ndp). Words are compared whole: an IPv6 address can contain what looks like
// a MAC. Two different answers are no answer.
func gatewayMAC(table string, r gatewayRoute) string {
	found := ""
	for _, line := range strings.Split(table, "\n") {
		if ifc := interfaceFrom(line); ifc != "" && ifc != r.iface {
			continue
		}
		hit, mac := false, ""
		for _, w := range strings.Fields(line) {
			w = strings.Trim(w, "()")
			if a, err := netip.ParseAddr(w); err == nil {
				hit = hit || a.WithZone("") == r.addr && (a.Zone() == "" || a.Zone() == r.iface)
			} else if mac == "" && macPattern.FindString(w) == w {
				mac = normalizeMAC(w)
			}
		}
		if !hit || mac == "" || mac == "00:00:00:00:00:00" || notADevice("", mac) {
			continue
		}
		if found != "" && found != mac {
			return ""
		}
		found = mac
	}
	return found
}
