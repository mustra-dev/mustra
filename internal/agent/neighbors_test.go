package agent

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

func neighborLines(list []proto.NeighborInfo) []string {
	var out []string
	for _, n := range list {
		out = append(out, strings.TrimRight(n.IP+" "+n.MAC+" "+n.Interface+" "+n.State, " "))
	}
	return out
}

// An IPv6 indicator never matched: only IPv4 rows were read.
func TestNeighborsIncludeIPv6(t *testing.T) {
	own := map[string]bool{"2001:db8::10": true, "fe80::10": true}
	for name, c := range map[string]struct {
		table string
		more6 []proto.NeighborInfo
		want  []string
	}{
		"ip neigh": {table: `fe80::1 dev eth0 lladdr 00:1e:c9:00:00:01 router REACHABLE
2001:db8::a:1:2:3:4 dev eth0 lladdr 00:1e:c9:00:00:02 STALE
2001:db8::dead dev eth0 FAILED
2001:db8::10 dev eth0 lladdr 00:1e:c9:00:00:09 STALE
fe80::1 dev eth1 lladdr 00:1e:c9:00:00:03 STALE
ff02::1 dev eth0 lladdr 33:33:00:00:00:01 NOARP
192.0.2.7 dev eth0 lladdr 00:1e:c9:00:00:02 REACHABLE`,
			want: []string{"192.0.2.7 00:1e:c9:00:00:02 eth0 reachable", "2001:db8:0:a:1:2:3:4 00:1e:c9:00:00:02 eth0 stale",
				"fe80::1 00:1e:c9:00:00:01 eth0 reachable", "fe80::1 00:1e:c9:00:00:03 eth1 stale"}},
		"arp and ndp": {table: `? (192.0.2.1) at 0:1e:c9:0:0:1 on en0 ifscope [ethernet]
Neighbor                        Linklayer Address  Netif Expire    St Flgs Prbs
2001:db8::1                     0:1e:c9:0:0:1      en0   23h59m58s S  R
2001:db8::2                     (incomplete)       en0   expired   N
fe80::1%en0                     0:1e:c9:0:0:1      en0   20h       S  R
fe80::10%en0                    0:1e:c9:0:0:9      en0   permanent R`,
			want: []string{"192.0.2.1 00:1e:c9:00:00:01 en0", "2001:db8::1 00:1e:c9:00:00:01 en0", "fe80::1 00:1e:c9:00:00:01 en0"}},
		"Windows": {table: `Interface: 192.0.2.10 --- 0x11
  192.0.2.1             00-1e-c9-00-00-01     dynamic`,
			more6: []proto.NeighborInfo{{IP: "2001:db8::1", MAC: "00:1e:c9:00:00:01", Interface: "Ethernet 2"}, {IP: "ff02::16", MAC: "33:33:00:00:00:16"}, {IP: "2001:db8::10", MAC: "00:1e:c9:00:00:09"}},
			want:  []string{"192.0.2.1 00:1e:c9:00:00:01", "2001:db8::1 00:1e:c9:00:00:01 Ethernet 2"}},
	} {
		if got := neighborLines(parseNeighbors(c.table, c.more6, own)); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, c.want)
		}
	}
}

// Many IPv6 addresses cannot crowd out IPv4, and a routed address is kept
// before a link-local one.
func TestIPv6NeighborsAreBounded(t *testing.T) {
	var b strings.Builder
	for i := range 3 * maxNeighbors6 {
		fmt.Fprintf(&b, "fe80::1:%x dev eth0 lladdr 00:1e:c9:00:%02x:%02x STALE\n", i+1, i>>8, i&255)
	}
	b.WriteString("2001:db8::5 dev eth0 lladdr 00:1e:c9:ff:00:01 STALE\n192.0.2.5 dev eth0 lladdr 00:1e:c9:ff:00:01 STALE\n")
	got := parseNeighbors(b.String(), nil, nil)
	if len(got) != maxNeighbors6+1 || got[0].IP != "192.0.2.5" || got[1].IP != "2001:db8::5" {
		t.Fatalf("%d neighbours, starting with %+v", len(got), got[:2])
	}
}

func FuzzParseNeighbors(f *testing.F) {
	f.Add("fe80::1%en0 0:1e:c9:0:0:1 en0 20h S R\n192.0.2.7 dev eth0 lladdr 00:1e:c9:00:00:02 REACHABLE")
	f.Fuzz(func(t *testing.T, table string) {
		for _, n := range parseNeighbors(table, nil, nil) {
			if n.IP == "" || n.MAC == "" || strings.Contains(n.IP, "%") {
				t.Fatalf("a neighbour without an address or a MAC: %+v", n)
			}
		}
	})
}

// Minimal Linux images have neither ip nor arp; the kernel's table is
// rewritten into the shape the parser already reads.
func TestProcNetARPFallback(t *testing.T) {
	raw := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.0.2.1        0x1         0x2         00:11:22:33:44:55     *        eth0\n" +
		"192.0.2.9        0x1         0x0         00:00:00:00:00:00     *        eth0\n"
	got := procNetARP(raw)
	if got != "192.0.2.1 dev eth0 lladdr 00:11:22:33:44:55\n192.0.2.9 dev eth0 lladdr 00:00:00:00:00:00\n" {
		t.Fatalf("procNetARP = %q", got)
	}
	line := strings.Split(got, "\n")[0]
	if ipPattern.FindString(line) != "192.0.2.1" || interfaceFrom(line) != "eth0" || macPattern.FindString(line) == "" {
		t.Errorf("rewritten line does not parse: %q", line)
	}
}

func TestDeviceOnALargerNetworkCanEndIn255(t *testing.T) {
	if notADevice("10.0.1.255", "00:1e:c9:aa:bb:cc") {
		t.Error("a device at 10.0.1.255 in a /16 was left out")
	}
	if !notADevice("10.0.255.255", "ff:ff:ff:ff:ff:ff") || !notADevice("239.255.255.250", "01:00:5e:7f:ff:fa") {
		t.Error("a broadcast or multicast address was taken for a device")
	}
}
