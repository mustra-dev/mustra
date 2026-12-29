// Package wol builds and sends Wake-on-LAN magic packets.
//
// It is shared by the agent, which relays wakes onto its own subnets, and
// the server, whose optional fallback sends a directed broadcast itself.
// Pure Go and no cgo, so it builds for every agent target.
package wol

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

// Ports are the UDP ports a magic packet is sent to. 9 (discard) is what
// most NICs and tools use; 7 (echo) is the other common one. A NIC in
// Wake-on-LAN mode does not care about the port at all: the ports matter
// only to switches and firewalls between relay and target.
var Ports = []int{9, 7}

// Limited is the limited broadcast address. Routers never forward it, so
// it reaches exactly the sending interface's own segment.
var Limited = netip.AddrFrom4([4]byte{255, 255, 255, 255})

// AllNodes is IPv6's all-nodes group on a link, what IPv6 has instead of a
// broadcast. It means a link only with a zone, which names the interface;
// routers never forward it, and a card that is asleep accepts it because
// neighbour discovery needs it to.
var AllNodes = netip.MustParseAddr("ff02::1")

// PacketSize is the size of a magic packet without a SecureOn password.
const PacketSize = 6 + 16*6

// ParseMAC normalises a 48-bit MAC in colon, hyphen, dot or bare-hex form
// to lower-case colon form. It refuses all-zero, broadcast and multicast
// addresses: none of them is a NIC that can be woken, and a "MAC" that
// is a group address would wake every machine listening to it.
func ParseMAC(s string) (net.HardwareAddr, error) {
	raw := strings.ToLower(strings.TrimSpace(s))
	clean := strings.NewReplacer(":", "", "-", "", ".", "").Replace(raw)
	if len(clean) != 12 {
		return nil, fmt.Errorf("%q is not a 48-bit MAC address", s)
	}
	b, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("%q is not a 48-bit MAC address", s)
	}
	mac := net.HardwareAddr(b)
	switch {
	case isAll(b, 0x00):
		return nil, errors.New("the all-zero MAC address cannot be woken")
	case isAll(b, 0xff):
		return nil, errors.New("the broadcast MAC address cannot be woken")
	case b[0]&0x01 == 1:
		return nil, fmt.Errorf("%s is a multicast address, not a network card", mac)
	}
	return mac, nil
}

// ParseSecureOn reads a SecureOn password: six bytes written like a MAC
// (aa:bb:cc:dd:ee:ff, or twelve hex digits). Empty means none.
func ParseSecureOn(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	clean := strings.NewReplacer(":", "", "-", "", ".", "").Replace(strings.ToLower(s))
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 6 {
		return nil, errors.New("a SecureOn password is six bytes written as twelve hex digits (aa:bb:cc:dd:ee:ff)")
	}
	return b, nil
}

// MagicPacket is six 0xFF bytes followed by the MAC sixteen times, then
// the SecureOn password when there is one.
func MagicPacket(mac net.HardwareAddr, secureOn []byte) ([]byte, error) {
	if len(mac) != 6 {
		return nil, fmt.Errorf("magic packets need a 48-bit MAC, got %d bytes", len(mac))
	}
	if len(secureOn) != 0 && len(secureOn) != 6 {
		return nil, errors.New("a SecureOn password is six bytes")
	}
	p := make([]byte, 0, PacketSize+len(secureOn))
	for range 6 {
		p = append(p, 0xff)
	}
	for range 16 {
		p = append(p, mac...)
	}
	return append(p, secureOn...), nil
}

// DirectedBroadcast is the broadcast address of an IPv4 prefix: every host
// bit set. A /31 or /32 has none (RFC 3021 point-to-point links), so it
// returns false for those.
func DirectedBroadcast(p netip.Prefix) (netip.Addr, bool) {
	p = p.Masked()
	if !p.Addr().Is4() || p.Bits() > 30 || p.Bits() < 1 {
		return netip.Addr{}, false
	}
	a := p.Addr().As4()
	host := uint32(0xffffffff) >> p.Bits()
	v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	v |= host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
}

// Send writes one packet to dst:port from local, the address of the
// interface it should leave by (zero for "let the OS choose"). Binding
// the source is what picks the interface: Linux and Windows route a
// limited broadcast out of the interface that owns the bound source, and
// a directed broadcast follows its connected route anyway. For IPv6 the
// destination's zone picks it. Go enables SO_BROADCAST on UDP sockets itself.
func Send(local, dst netip.Addr, port int, packet []byte) error {
	var laddr *net.UDPAddr
	if local.IsValid() {
		laddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0))
	}
	network := "udp4"
	if dst.Is6() {
		network = "udp6"
	}
	conn, err := net.ListenUDP(network, laddr)
	if err != nil {
		return fmt.Errorf("open a UDP socket on %s: %w", local, err)
	}
	defer conn.Close()
	_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.WriteToUDPAddrPort(packet, netip.AddrPortFrom(dst, uint16(port))); err != nil {
		return fmt.Errorf("send to %s: %w", netip.AddrPortFrom(dst, uint16(port)), err)
	}
	return nil
}

func isAll(b []byte, v byte) bool {
	for _, c := range b {
		if c != v {
			return false
		}
	}
	return true
}
