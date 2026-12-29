package agent

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

func routeList(routes []gatewayRoute) string {
	var out []string
	for _, r := range routes {
		out = append(out, r.iface+" "+r.addr.String())
	}
	return strings.Join(out, ", ")
}

// The Linux text was recorded on Linux and its addresses replaced. The macOS
// and Windows text is written from those systems' documented formats, not
// recorded on one.
func TestDefaultRouteParsers(t *testing.T) {
	const procRoute = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"wlan0\t00000000\t0100000A\t0003\t0\t0\t600\t00000000\t0\t0\t0\n" +
		"tun0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n" +
		"eth0\t0001A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n" +
		"eth0\t00000000\t0201A8C0\t0003\t0\t0\t0\t00000080\t0\t0\t0\n" // 0.0.0.0/1
	if got := routeList(parseProcRoute(procRoute)); got != "eth0 192.168.1.1, wlan0 10.0.0.1" {
		t.Errorf("/proc/net/route: %s", got)
	}
	const zero = "00000000000000000000000000000000"
	const procRoute6 = "20010db8000000000000000000000000 40 " + zero + " 00 " + zero + " 00000100 00000001 00000000 00000001     eth0\n" +
		zero + " 00 " + zero + " 00 fe800000000000000000000000000001 00000400 00000001 00000000 00450003     eth0\n" +
		zero + " 00 " + zero + " 00 " + zero + " ffffffff 00000001 00000000 00200200       lo\n"
	if got := routeList(parseProcRoute6(procRoute6)); got != "eth0 fe80::1" {
		t.Errorf("/proc/net/ipv6_route: %s", got)
	}
	const mac = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0
default            link#18            UCSIg           bridge100      !
127                127.0.0.1          UCS                   lo0
192.168.1.1/32     link#6             UCS                   en0      !

Internet6:
Destination                             Gateway                                 Flags               Netif Expire
default                                 fe80::1%en0                             UGcg                  en0
default                                 fe80::%utun0                            UGcIg               utun0
::1                                     ::1                                     UHL                   lo0
`
	if got := routeList(parseNetstatRoutes(mac)); got != "en0 192.168.1.1, en0 fe80::1" {
		t.Errorf("netstat on macOS: %s", got)
	}
	const older = `Destination        Gateway            Flags        Refs      Use   Netif Expire
default            192.168.1.1        UGSc           95        0     en0
`
	if got := routeList(parseNetstatRoutes(older)); got != "en0 192.168.1.1" {
		t.Errorf("netstat with counters: %s", got)
	}
}

func TestGatewayMACFromTheNeighbourTable(t *testing.T) {
	v4, v6 := parseNetstatRoutes("Destination Gateway Flags Netif\ndefault 192.168.1.1 UG en0")[0],
		parseNetstatRoutes("Destination Gateway Flags Netif\ndefault fe80::1%en0 UG en0")[0]
	for _, c := range []struct {
		name, table string
		route       gatewayRoute
		want        string
	}{
		{"ip neigh", "192.168.1.10 dev en0 lladdr 00:00:00:00:00:10 STALE\n192.168.1.1 dev en0 lladdr 3c:37:86:00:00:01 REACHABLE", v4, "3c:37:86:00:00:01"},
		{"ip neigh, IPv6", "fe80::1 dev en0 lladdr 3c:37:86:00:00:01 router STALE", v6, "3c:37:86:00:00:01"},
		{"another interface's", "192.168.1.1 dev en1 lladdr 3c:37:86:00:00:01 REACHABLE", v4, ""},
		{"no answer", "192.168.1.1 dev en0 FAILED\n? (192.168.1.1) at (incomplete) on en0 ifscope [ethernet]", v4, ""},
		{"arp on macOS", "? (192.168.1.1) at 3c:37:86:0:0:1 on en0 ifscope [ethernet]", v4, "3c:37:86:00:00:01"},
		{"ndp on macOS", "Neighbor                        Linklayer Address  Netif Expire    St Flgs Prbs\nfe80::1%en1  3c:37:86:0:0:2  en1 23h S R\nfe80::1%en0  3c:37:86:0:0:1  en0 23h S R", v6, "3c:37:86:00:00:01"},
		{"arp on Windows", "\r\nInterface: 192.168.1.5 --- 0xb\r\n  Internet Address      Physical Address      Type\r\n  192.168.1.1           3c-37-86-00-00-01     dynamic\r\n  192.168.1.255         ff-ff-ff-ff-ff-ff     static\r\n", v4, "3c:37:86:00:00:01"},
		{"two answers", "  192.168.1.1  3c-37-86-00-00-01  dynamic\n  192.168.1.1  3c-37-86-00-00-02  dynamic", v4, ""},
		{"an address that contains one", "2001:db8:11:22:33:44:55:66 dev en0 lladdr 3c:37:86:00:00:09 STALE", v4, ""},
	} {
		if got := gatewayMAC(c.table, c.route); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

func TestAttachGateways(t *testing.T) {
	ifaces := []proto.NetworkInterfaceInfo{{Name: "lo"}, {Name: "eth0"}}
	r := parseProcRoute("eth0 00000000 0101A8C0 0003 0 0 0 00000000\neth0 00000000 0101A8C0 0003 0 0 9 00000000\neth0 00000000 0201A8C0 0003 0 0 9 00000000")
	attachGateways(ifaces, r, "192.168.1.1 dev eth0 lladdr 3c:37:86:00:00:01 STALE")
	want := []proto.GatewayInfo{{Address: "192.168.1.1", MAC: "3c:37:86:00:00:01"}, {Address: "192.168.1.2"}}
	if ifaces[0].Gateways != nil || !reflect.DeepEqual(ifaces[1].Gateways, want) {
		t.Errorf("%+v", ifaces)
	}
	addGateways(context.Background(), ifaces) // this machine's own: whatever it has, no crash
}
