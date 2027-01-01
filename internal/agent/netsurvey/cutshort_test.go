package netsurvey

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/mustra-dev/mustra/internal/proto"
)

// fakeSNMP answers the system group and the first column of the interface
// table on loopback, then calls silent and answers nothing more.
func fakeSNMP(t *testing.T, silent func()) netip.Addr {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	old := snmpPort
	snmpPort = conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	t.Cleanup(func() { conn.Close(); snmpPort = old })
	dec := &gosnmp.GoSNMP{Version: gosnmp.Version2c, Community: "c"}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			req, err := dec.SnmpDecodePacket(buf[:n])
			if err != nil || len(req.Variables) == 0 {
				continue
			}
			ans := gosnmp.SnmpPacket{Version: gosnmp.Version2c, Community: "c", PDUType: gosnmp.GetResponse, RequestID: req.RequestID}
			switch name := normalizeOID(req.Variables[0].Name); {
			case name == oidSysDescr:
				ans.Variables = []gosnmp.SnmpPDU{{Name: oidSysDescr, Type: gosnmp.OctetString, Value: []byte("switch os")},
					{Name: oidSysName, Type: gosnmp.OctetString, Value: []byte("sw-1")}}
			case name == oidIfDescr:
				ans.Variables = []gosnmp.SnmpPDU{{Name: oidIfDescr + ".1", Type: gosnmp.OctetString, Value: []byte("port 1")}}
			default:
				silent()
				continue
			}
			if b, err := ans.MarshalMsg(); err == nil {
				_, _ = conn.WriteToUDP(b, from)
			}
		}
	}()
	return netip.MustParseAddr("127.0.0.1")
}

// A device that answered and was still being read when the run ended is
// reported, apart from the finished ones and without the table cut short.
func TestDeviceCutShortIsPartial(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr := fakeSNMP(t, cancel)
	plan := &Plan{Prefixes: []netip.Prefix{netip.PrefixFrom(addr, 32)}}
	res := newResults(plan)
	job := proto.NetSurveyJob{SNMP: &proto.NetSurveyCred{Version: "2c", Community: "c"}}
	probeHost(ctx, NewLimiter(1000), job, map[string]bool{proto.NetSurveySNMP: true}, nil, addr, 5*time.Second, res)
	if got := res.devices(); len(got) != 0 {
		t.Errorf("half an answer is among the finished devices: %+v", got)
	}
	if len(res.partial) != 1 || res.partial[0].Name != "sw-1" || res.partial[0].IP != "127.0.0.1" || len(res.partial[0].Interfaces) != 0 {
		t.Errorf("partial: %+v", res.partial)
	}
	if n := res.notes(); len(n) != 0 {
		t.Errorf("the end of the run is counted as an error: %+v", n)
	}
}

func TestReachedAddr(t *testing.T) {
	hosts := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.3")}
	for _, c := range []struct {
		asked []bool
		want  string
	}{
		{[]bool{false, true, true}, "0.0.0.0"},
		{[]bool{true, false, true}, "192.0.2.1"},
		{[]bool{true, true, true}, "192.0.2.3"},
	} {
		if got := reachedAddr(hosts, c.asked); got != c.want {
			t.Errorf("%v: %s, want %s", c.asked, got, c.want)
		}
	}
}

func TestRunSaysHowFarItGot(t *testing.T) {
	env := Env{Networks: func() ([]LocalNet, error) { return local("192.0.2.10/24"), nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	rep := Run(ctx, proto.NetSurveyJob{Subnets: []string{"192.0.2.0/24"}, Protocols: []string{proto.NetSurveyModbus}, TimeoutMillis: 5000}, env)
	if !strings.HasPrefix(rep.Reached, "192.0.2.") && rep.Reached != "0.0.0.0" {
		t.Errorf("a run cut short reached %q", rep.Reached)
	}
}
