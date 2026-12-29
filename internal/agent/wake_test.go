package agent

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

type sentPacket struct {
	local, dst netip.Addr
	port       int
	packet     []byte
}

func testWakeRelay(sent *[]sentPacket) *wakeRelay {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return &wakeRelay{
		ifaces: func() ([]wakeIface, error) {
			return []wakeIface{
				{Name: "eth0", Addr: netip.MustParseAddr("192.168.10.5"), Prefix: netip.MustParsePrefix("192.168.10.0/24")},
				{Name: "eth1", Addr: netip.MustParseAddr("172.16.0.9"), Prefix: netip.MustParsePrefix("172.16.0.0/22")},
			}, nil
		},
		send: func(local, dst netip.Addr, port int, packet []byte) error {
			*sent = append(*sent, sentPacket{local, dst, port, append([]byte(nil), packet...)})
			return nil
		},
		sleep: func(time.Duration) {},
		now:   func() time.Time { return now },
	}
}

func TestWakeRelaySendsOnlyToOwnSubnetBroadcasts(t *testing.T) {
	var sent []sentPacket
	w := testWakeRelay(&sent)
	res := w.run(context.Background(), &proto.WakeJob{Targets: []proto.WakeTarget{
		{MAC: "AA-BB-CC-00-11-22", Subnet: "192.168.10.0/24"},
		{MAC: "aa:bb:cc:00:11:33", Subnet: "172.16.1.0/22"},   // same network, host bits set
		{MAC: "aa:bb:cc:00:11:44", Subnet: "198.51.100.0/24"}, // not ours
		{MAC: "ff:ff:ff:ff:ff:ff", Subnet: "192.168.10.0/24"},
		{MAC: "aa:bb:cc:00:11:22", Subnet: "192.168.10.0/24"}, // duplicate
	}})
	if !res.OK || res.Wake == nil || len(res.Wake.Targets) != 5 {
		t.Fatalf("result = %+v", res)
	}
	r := res.Wake.Targets
	if r[0].Error != "" || r[0].Sent != 2*2*wakeRepeats || r[0].Interface != "eth0" || r[0].MAC != "aa:bb:cc:00:11:22" {
		t.Errorf("target 0 = %+v", r[0])
	}
	if r[1].Error != "" || r[1].Interface != "eth1" {
		t.Errorf("target 1 = %+v", r[1])
	}
	if !strings.Contains(r[2].Error, "no address on 198.51.100.0/24") || r[2].Sent != 0 {
		t.Errorf("target 2 = %+v", r[2])
	}
	if r[3].Error == "" || r[3].Sent != 0 {
		t.Errorf("broadcast MAC accepted: %+v", r[3])
	}
	if !strings.Contains(r[4].Error, "duplicate") {
		t.Errorf("duplicate sent: %+v", r[4])
	}
	allowed := map[string]bool{"192.168.10.255": true, "172.16.3.255": true, "255.255.255.255": true}
	for _, p := range sent {
		if !allowed[p.dst.String()] {
			t.Errorf("packet to %s", p.dst)
		}
		if p.port != 9 && p.port != 7 {
			t.Errorf("packet to port %d", p.port)
		}
		if len(p.packet) != 102 {
			t.Errorf("packet length %d", len(p.packet))
		}
		if p.dst.String() == "192.168.10.255" && p.local.String() != "192.168.10.5" {
			t.Errorf("left from %s", p.local)
		}
	}
	if len(sent) != 2*2*2*wakeRepeats {
		t.Errorf("sent %d packets, want %d", len(sent), 2*2*2*wakeRepeats)
	}
}

func TestWakeRelayBounds(t *testing.T) {
	var sent []sentPacket
	w := testWakeRelay(&sent)
	if res := w.run(context.Background(), nil); res.OK {
		t.Error("empty job accepted")
	}
	big := &proto.WakeJob{}
	for range proto.WakeMaxTargets + 1 {
		big.Targets = append(big.Targets, proto.WakeTarget{MAC: "aa:bb:cc:00:11:22", Subnet: "192.168.10.0/24"})
	}
	if res := w.run(context.Background(), big); res.OK || len(sent) != 0 {
		t.Errorf("oversized job: %+v, %d sent", res, len(sent))
	}
	// The rate window spans commands.
	if got := w.admit(wakeRateTargets - 1); got != wakeRateTargets-1 {
		t.Fatalf("admit = %d", got)
	}
	res := w.run(context.Background(), &proto.WakeJob{Targets: []proto.WakeTarget{
		{MAC: "aa:bb:cc:00:11:22", Subnet: "192.168.10.0/24"},
		{MAC: "aa:bb:cc:00:11:23", Subnet: "192.168.10.0/24"},
	}})
	if res.Wake.Targets[0].Error != "" || !strings.Contains(res.Wake.Targets[1].Error, "limit") {
		t.Errorf("rate limit: %+v", res.Wake.Targets)
	}
}

func TestWakeRelayReportsSendErrors(t *testing.T) {
	var sent []sentPacket
	w := testWakeRelay(&sent)
	w.send = func(netip.Addr, netip.Addr, int, []byte) error { return errors.New("network is unreachable") }
	res := w.run(context.Background(), &proto.WakeJob{Targets: []proto.WakeTarget{{MAC: "aa:bb:cc:00:11:22", Subnet: "192.168.10.0/24"}}})
	if res.Wake.Targets[0].Sent != 0 || !strings.Contains(res.Wake.Targets[0].Error, "unreachable") {
		t.Errorf("%+v", res.Wake.Targets[0])
	}
}

func TestWakeRelayIPv6(t *testing.T) {
	var sent []sentPacket
	w := testWakeRelay(&sent)
	w.ifaces = func() ([]wakeIface, error) {
		return []wakeIface{
			{Name: "eth0", Addr: netip.MustParseAddr("2001:db8:1::5"), Prefix: netip.MustParsePrefix("2001:db8:1::/64")},
			{Name: "eth1", Addr: netip.MustParseAddr("2001:db8:2::5"), Prefix: netip.MustParsePrefix("2001:db8:2::/64")},
		}, nil
	}
	res := w.run(context.Background(), &proto.WakeJob{Targets: []proto.WakeTarget{
		{MAC: "aa:bb:cc:00:11:22", Subnet: "2001:db8:2::/64"},
		{MAC: "aa:bb:cc:00:11:33", Subnet: "2001:db8:3::/64"}, // not ours
		{MAC: "aa:bb:cc:00:11:44", Subnet: "fe80::/64"},       // on every link
		{MAC: "aa:bb:cc:00:11:55", Subnet: "ff02::/16"},
	}})
	r := res.Wake.Targets
	if r[0].Error != "" || r[0].Sent != 2*wakeRepeats || r[0].Interface != "eth1" {
		t.Errorf("target 0 = %+v", r[0])
	}
	for i := 1; i < 4; i++ {
		if r[i].Error == "" || r[i].Sent != 0 {
			t.Errorf("target %d = %+v", i, r[i])
		}
	}
	for _, p := range sent {
		if p.dst.String() != "ff02::1%eth1" || p.local.String() != "2001:db8:2::5" {
			t.Errorf("packet from %s to %s", p.local, p.dst)
		}
	}
}
