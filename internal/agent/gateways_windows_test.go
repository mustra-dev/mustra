package agent

import (
	"context"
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
	t.Logf("%d gateway(s) compared, %d IPv6 network(s) on the link", compared, len(adapterOnLink6()))
}
