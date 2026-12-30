package agent

import (
	"context"
	"net/netip"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestWindowsNeighbourTable(t *testing.T) {
	if n := unsafe.Sizeof(mibIPNetRow2{}); n != 88 {
		t.Fatalf("MIB_IPNET_ROW2 is 88 bytes, not %d", n)
	}
	ctx := context.Background()
	table, err := neighborTable(ctx)
	if err != nil {
		t.Fatal(err)
	}
	index := map[string]uint32{}
	eachAdapter(adapterNamesOnly, func(a *windows.IpAdapterAddresses) {
		index[windows.UTF16PtrToString(a.FriendlyName)] = a.IfIndex
	})
	compared := 0
	for _, r := range adapterGateways() {
		if !r.addr.Is4() {
			t.Logf("IPv6 gateway: MAC address known: %v", r.mac != "")
			continue
		}
		// `arp -a` and the API read one table.
		if want := gatewayMAC(table, r); want != "" {
			compared++
			if got := neighborMAC(r.addr, index[r.iface]); got != want {
				t.Errorf("the API and arp -a disagree about a gateway: lengths %d and %d", len(got), len(want))
			}
		}
	}
	var row struct {
		NumEntries uint32
		_          uint32
		Rows       [1]mibIPNetRow2
	}
	if off := unsafe.Offsetof(row.Rows); off != 8 {
		t.Errorf("the rows of MIB_IPNET_TABLE2 start at 8, not %d", off)
	}
	for _, n := range windowsNeighbors6() {
		if a, err := netip.ParseAddr(n.IP); err != nil || !a.Is6() || normalizeMAC(n.MAC) == "" {
			t.Error("an IPv6 neighbour without a usable address or MAC")
		}
	}
	t.Logf("%d gateway(s) compared, %d IPv6 network(s) on the link", compared, len(adapterOnLink6()))
}
