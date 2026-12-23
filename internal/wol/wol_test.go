package wol

import (
	"bytes"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestParseMAC(t *testing.T) {
	for in, want := range map[string]string{
		"AA:BB:CC:DD:EE:01": "aa:bb:cc:dd:ee:01",
		"aa-bb-cc-dd-ee-01": "aa:bb:cc:dd:ee:01",
		"aabb.ccdd.ee01":    "aa:bb:cc:dd:ee:01",
		" aabbccddee01 ":    "aa:bb:cc:dd:ee:01",
	} {
		got, err := ParseMAC(in)
		if err != nil || got.String() != want {
			t.Errorf("ParseMAC(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:zz", "00:00:00:00:00:00",
		"ff:ff:ff:ff:ff:ff", "01:00:5e:00:00:01", "aa:bb:cc:dd:ee:ff:00:11"} {
		if _, err := ParseMAC(bad); err == nil {
			t.Errorf("ParseMAC(%q) accepted", bad)
		}
	}
}

func TestMagicPacket(t *testing.T) {
	mac, _ := ParseMAC("de:ad:be:ef:00:01")
	p, err := MagicPacket(mac, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != PacketSize || PacketSize != 102 {
		t.Fatalf("len = %d, want 102", len(p))
	}
	if !bytes.Equal(p[:6], bytes.Repeat([]byte{0xff}, 6)) {
		t.Fatalf("header = % x", p[:6])
	}
	for i := range 16 {
		if !bytes.Equal(p[6+i*6:12+i*6], mac) {
			t.Fatalf("repetition %d = % x", i, p[6+i*6:12+i*6])
		}
	}
	pw, _ := ParseSecureOn("01:02:03:04:05:06")
	p, err = MagicPacket(mac, pw)
	if err != nil || len(p) != 108 || !bytes.Equal(p[102:], []byte{1, 2, 3, 4, 5, 6}) {
		t.Fatalf("SecureOn packet = % x, %v", p, err)
	}
	if _, err := ParseSecureOn("0102"); err == nil {
		t.Fatal("short SecureOn password accepted")
	}
	if _, err := MagicPacket(net.HardwareAddr{1, 2, 3}, nil); err == nil {
		t.Fatal("short MAC accepted")
	}
}

func TestDirectedBroadcast(t *testing.T) {
	for in, want := range map[string]string{
		"192.168.1.20/24": "192.168.1.255",
		"172.20.0.0/16":   "172.20.255.255",
		"172.16.5.9/30":   "172.16.5.11",
		"192.0.2.77/27":   "192.0.2.95",
	} {
		got, ok := DirectedBroadcast(netip.MustParsePrefix(in))
		if !ok || got.String() != want {
			t.Errorf("DirectedBroadcast(%s) = %s, %v; want %s", in, got, ok, want)
		}
	}
	for _, in := range []string{"192.0.2.1/31", "192.0.2.1/32", "2001:db8::/64", "0.0.0.0/0"} {
		if _, ok := DirectedBroadcast(netip.MustParsePrefix(in)); ok {
			t.Errorf("DirectedBroadcast(%s) has a broadcast address", in)
		}
	}
}

// TestSendDelivers sends a real packet over loopback and reads it back.
func TestSendDelivers(t *testing.T) {
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skip("no loopback UDP:", err)
	}
	defer l.Close()
	mac, _ := ParseMAC("02:00:00:00:00:42")
	p, _ := MagicPacket(mac, nil)
	port := l.LocalAddr().(*net.UDPAddr).Port
	if err := Send(netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1"), port, p); err != nil {
		t.Fatal(err)
	}
	_ = l.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 200)
	n, _, err := l.ReadFromUDP(buf)
	if err != nil || !bytes.Equal(buf[:n], p) {
		t.Fatalf("read %d bytes, %v", n, err)
	}
}
