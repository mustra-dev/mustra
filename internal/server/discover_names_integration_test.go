package server

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

const dnsServFail, dnsNXDomain = 2, 3

// fakeDNS is a DNS server that answers every question with rcode.
func fakeDNS(t *testing.T, rcode byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			buf[2] |= 0x80 // the question, marked as an answer
			buf[3] = buf[3]&0xf0 | rcode
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

// A DNS server that fails says nothing about a device's name. One that
// answers that there is none does.
func TestDeviceNameSurvivesADNSOutage(t *testing.T) {
	s, st, _ := threatRemediationFixture(t, "1.8.0")
	ctx := context.Background()
	const mac = "28:70:4e:99:12:07"
	name := func() store.NetworkDevice {
		t.Helper()
		devs, err := st.ListNetworkDevices(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range devs {
			if d.MAC == mac {
				return d
			}
		}
		t.Fatal("the device is gone")
		return store.NetworkDevice{}
	}
	if _, err := st.ObserveNetworkDevices(ctx, []store.NetworkDevice{{MAC: mac, IP: "192.0.2.77", SeenBy: []string{"web-01"}, LastSeen: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		code byte
		want string
	}{{dnsServFail, "printer.example"}, {dnsNXDomain, ""}} {
		if err := st.SetNetworkDeviceName(ctx, mac, "printer.example"); err != nil {
			t.Fatal(err)
		}
		if err := st.ResetNetworkDeviceNames(ctx); err != nil {
			t.Fatal(err)
		}
		if err := st.SetSetting(ctx, settingDiscoverDNS, fakeDNS(t, tc.code), "test"); err != nil {
			t.Fatal(err)
		}
		s.lookupDeviceNames(ctx)
		d := name()
		if d.Name != tc.want {
			t.Errorf("%v: name %q, want %q", tc.code, d.Name, tc.want)
		}
		if d.NameAt == nil {
			t.Fatalf("%v: due again on the next pass", tc.code)
		}
		if soon := time.Until(d.NameAt.Add(discoverNameRefresh)) <= discoverNameRetry; soon != (tc.want != "") {
			t.Errorf("%v: looked up again at %v", tc.code, d.NameAt.Add(discoverNameRefresh))
		}
	}
}
