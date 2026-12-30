package agent

import (
	"net"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/mustra-dev/mustra/internal/proto"
)

// eachAdapter walks GetAdaptersAddresses, whose friendly names are the ones
// the rest of the sensor uses.
func eachAdapter(flags uint32, visit func(*windows.IpAdapterAddresses)) {
	size := uint32(16 << 10)
	for range 4 { // the list can grow between the two calls
		buf := make([]uint64, (size+7)/8) // aligned for the structures in it
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW && size <= 4<<20 {
			continue
		}
		if err != nil {
			return
		}
		for a := first; a != nil; a = a.Next {
			visit(a)
		}
		return
	}
}

const adapterNamesOnly = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER

// adapterGateways lists each adapter's gateways. `arp -a` has no IPv6
// neighbours, so an IPv6 router's MAC address is asked for here.
func adapterGateways() []gatewayRoute {
	var out []gatewayRoute
	eachAdapter(windows.GAA_FLAG_INCLUDE_GATEWAYS|adapterNamesOnly, func(a *windows.IpAdapterAddresses) {
		for g := a.FirstGatewayAddress; g != nil; g = g.Next {
			ip, ok := netip.AddrFromSlice(g.Address.IP())
			if !ok || !usableGateway(ip.Unmap()) {
				continue
			}
			r := gatewayRoute{iface: windows.UTF16PtrToString(a.FriendlyName), addr: ip.Unmap()}
			if r.addr.Is6() {
				r.mac = neighborMAC(r.addr, a.Ipv6IfIndex)
			}
			out = append(out, r)
		}
	})
	return out
}

// adapterOnLink6 lists the IPv6 routes that go to no router.
func adapterOnLink6() []linkPrefix {
	names := map[uint32]string{}
	eachAdapter(adapterNamesOnly, func(a *windows.IpAdapterAddresses) {
		names[a.Ipv6IfIndex] = windows.UTF16PtrToString(a.FriendlyName)
	})
	var table *windows.MibIpForwardTable2
	if windows.GetIpForwardTable2(windows.AF_INET6, &table) != nil {
		return nil
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var out []linkPrefix
	for _, r := range table.Rows() {
		dst := (*windows.RawSockaddrInet6)(unsafe.Pointer(&r.DestinationPrefix.Prefix))
		hop := (*windows.RawSockaddrInet6)(unsafe.Pointer(&r.NextHop))
		if dst.Family != windows.AF_INET6 || hop.Addr != [16]byte{} || names[r.InterfaceIndex] == "" {
			continue
		}
		if p := netip.PrefixFrom(netip.AddrFrom16(dst.Addr), int(r.DestinationPrefix.PrefixLength)); p.IsValid() && usableOnLink(p) {
			out = append(out, linkPrefix{names[r.InterfaceIndex], p})
		}
	}
	return out
}

// mibIPNetRow2 is MIB_IPNET_ROW2, one entry of the neighbour table:
// https://learn.microsoft.com/windows/win32/api/netioapi/ns-netioapi-mib_ipnet_row2
type mibIPNetRow2 struct {
	Address               windows.RawSockaddrInet6 // SOCKADDR_INET union
	InterfaceIndex        uint32
	InterfaceLuid         uint64
	PhysicalAddress       [32]byte
	PhysicalAddressLength uint32
	State                 uint32
	Flags                 uint8
	ReachabilityTime      uint32
}

var (
	iphlpapi           = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIPNetEntry2 = iphlpapi.NewProc("GetIpNetEntry2")
	procGetIPNetTable2 = iphlpapi.NewProc("GetIpNetTable2")
)

// known says that the row holds the MAC address of a device that answered:
// NlnsUnreachable and NlnsIncomplete were asked, and did not.
func (r *mibIPNetRow2) known() bool {
	return r.State >= 2 && r.PhysicalAddressLength == 6
}

// windowsNeighbors6 reads the IPv6 half of the neighbour table, which
// `arp -a` does not list. Nothing is sent to ask.
func windowsNeighbors6() []proto.NeighborInfo {
	if procGetIPNetTable2.Find() != nil {
		return nil
	}
	names := map[uint32]string{}
	eachAdapter(adapterNamesOnly, func(a *windows.IpAdapterAddresses) {
		names[a.Ipv6IfIndex] = windows.UTF16PtrToString(a.FriendlyName)
	})
	// MIB_IPNET_TABLE2: a count, then the rows, aligned to 8 bytes.
	var table *struct {
		NumEntries uint32
		_          uint32
		Rows       [1]mibIPNetRow2
	}
	if rc, _, _ := procGetIPNetTable2.Call(windows.AF_INET6, uintptr(unsafe.Pointer(&table))); rc != 0 || table == nil {
		return nil
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var out []proto.NeighborInfo
	for _, r := range unsafe.Slice(&table.Rows[0], int(table.NumEntries)) {
		if r.Address.Family == windows.AF_INET6 && r.known() {
			out = append(out, proto.NeighborInfo{IP: netip.AddrFrom16(r.Address.Addr).String(),
				MAC: net.HardwareAddr(r.PhysicalAddress[:6]).String(), Interface: names[r.InterfaceIndex]})
		}
	}
	return out
}

// neighborMAC is what the neighbour table holds for an address on one
// interface, or "". It only reads: nothing is sent to ask.
func neighborMAC(addr netip.Addr, ifIndex uint32) string {
	if procGetIPNetEntry2.Find() != nil {
		return ""
	}
	row := mibIPNetRow2{InterfaceIndex: ifIndex}
	if addr.Is4() {
		v4 := (*windows.RawSockaddrInet4)(unsafe.Pointer(&row.Address))
		v4.Family, v4.Addr = windows.AF_INET, addr.As4()
	} else {
		row.Address.Family, row.Address.Addr = windows.AF_INET6, addr.As16()
	}
	if rc, _, _ := procGetIPNetEntry2.Call(uintptr(unsafe.Pointer(&row))); rc != 0 {
		return ""
	}
	if !row.known() {
		return ""
	}
	return net.HardwareAddr(row.PhysicalAddress[:6]).String()
}
