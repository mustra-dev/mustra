package agent

import (
	"fmt"
	"net/netip"
	"reflect"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestOnLinkPrefixes(t *testing.T) {
	const zero = "00000000000000000000000000000000"
	row := func(dst, bits, hop, flags, dev string) string {
		return fmt.Sprintf("%s %s %s 00 %s 00000100 00000001 00000000 %s %s\n", dst, bits, zero, hop, flags, dev)
	}
	const net1, net2 = "20010db8000100000000000000000000", "fd00000000000000000000000000000a"
	raw := row(net1, "40", zero, "00000001", "eth0") +
		row("20010db8000200000000000000000000", "40", "fe800000000000000000000000000001", "00000003", "eth0") + // behind a router
		row("20010db8000300000000000000000000", "40", zero, "00000201", "lo") + // refused
		row("fe800000000000000000000000000000", "40", zero, "00000001", "eth0") +
		row(net2, "80", zero, "00000001", "eth0") + // one address
		row("ff000000000000000000000000000000", "08", zero, "00000001", "eth0") +
		row(zero, "00", zero, "00000001", "tun0") +
		row(net1, "ff", zero, "00000001", "eth0") + row("zz", "40", zero, "00000001", "eth0") + "short\n"
	want := []linkPrefix{{"eth0", netip.MustParsePrefix("2001:db8:1::/64")}}
	if got := parseProcOnLink6(raw); !reflect.DeepEqual(got, want) {
		t.Errorf("/proc/net/ipv6_route: %v", got)
	}
	const mac = `Routing tables

Internet6:
Destination                             Gateway                                 Flags               Netif Expire
default                                 fe80::1%en0                             UGcg                  en0
2001:db8:1::/64                         link#6                                  UC                    en0
2001:db8:1::5                           aa:bb:cc:0:0:1                          UHL                   lo0
2001:db8:2::/64                         fe80::1%en0                             UGc                   en0
2001:db8:3::/64                         link#6                                  UCR                   en0
fe80::%en0/64                           link#6                                  UCI                   en0
ff00::/8                                link#6                                  UmCI                  en0
`
	want[0].iface = "en0"
	if got := parseNetstatOnLink6(mac); !reflect.DeepEqual(got, want) {
		t.Errorf("netstat: %v", got)
	}
}

func TestOnLinkForAnAddressAlone(t *testing.T) {
	reads := 0
	links := func() []linkPrefix {
		reads++
		return []linkPrefix{
			{"eth0", netip.MustParsePrefix("2001:db8::/32")}, {"eth0", netip.MustParsePrefix("2001:db8:1::/64")},
			{"eth1", netip.MustParsePrefix("2001:db8:9::/64")},
		}
	}
	ifaces := []proto.NetworkInterfaceInfo{
		{Name: "lo", Addresses: []string{"::1/128", "127.0.0.1/8"}},
		{Name: "wlan0", Addresses: []string{"192.168.1.5/24", "2001:db8:7::5/64", "fe80::1/64"}},
	}
	addOnLink(ifaces, links)
	if reads != 0 || ifaces[0].OnLink != nil || ifaces[1].OnLink != nil {
		t.Errorf("nothing to look up: %d reads, %+v", reads, ifaces)
	}
	ifaces = append(ifaces,
		proto.NetworkInterfaceInfo{Name: "eth0", Up: true, Addresses: []string{"2001:db8:1::5/128", "2001:db8:1::6/128", "fe80::2/64"}},
		proto.NetworkInterfaceInfo{Name: "eth1", Up: true, Addresses: []string{"2001:db8:1::7/128"}})
	addOnLink(ifaces, links)
	addWakeInfo(ifaces, nil, map[string]bool{"eth0": true, "eth1": true})
	if reads != 1 || !reflect.DeepEqual(ifaces[2].OnLink, []string{"2001:db8:1::/64"}) || ifaces[3].OnLink != nil {
		t.Errorf("%d reads, %+v", reads, ifaces)
	}
	if !ifaces[2].WakeRelayIPv6 || ifaces[3].WakeRelayIPv6 {
		t.Error("only the interface whose network is known can relay")
	}
}
