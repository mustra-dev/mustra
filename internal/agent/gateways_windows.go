package agent

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// adapterGateways asks GetAdaptersAddresses, which lists each adapter's
// gateways under the friendly name the rest of the sensor uses.
func adapterGateways() []gatewayRoute {
	const flags = windows.GAA_FLAG_INCLUDE_GATEWAYS | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(16 << 10)
	for range 4 { // the list can grow between the two calls
		buf := make([]uint64, (size+7)/8) // aligned for the structures in it
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW && size <= 4<<20 {
			continue
		}
		if err != nil {
			return nil
		}
		var out []gatewayRoute
		for a := first; a != nil; a = a.Next {
			for g := a.FirstGatewayAddress; g != nil; g = g.Next {
				if ip, ok := netip.AddrFromSlice(g.Address.IP()); ok && usableGateway(ip.Unmap()) {
					out = append(out, gatewayRoute{windows.UTF16PtrToString(a.FriendlyName), ip.Unmap()})
				}
			}
		}
		return out
	}
	return nil
}
