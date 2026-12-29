package agent

import (
	"fmt"
	"net"
	"net/netip"
	"testing"
)

// Isolating the machine the broker runs on would leave its own connection
// working and cut everybody else's.
func TestQuarantineRefusedWhereTheBrokerRuns(t *testing.T) {
	own := map[string]bool{"192.0.2.10": true, "fe80::1": true}
	for broker, refused := range map[string]bool{
		"127.0.0.1:4222": true, "[::1]:4222": true, "192.0.2.10:4222": true, "[::ffff:192.0.2.10]:4222": true,
		"192.0.2.11:4222": false, "[2001:db8::1]:4222": false,
	} {
		err := brokerIsHere([]netip.AddrPort{netip.MustParseAddrPort("198.51.100.1:4222"), netip.MustParseAddrPort(broker)}, own)
		if (err != nil) != refused {
			t.Errorf("%s: %v", broker, err)
		}
	}
}

// The broker can be reached at an address that is not the machine's, such as
// a public one in front of it.
func TestQuarantineFindsABrokerBehindAnotherAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			fmt.Fprint(c, `INFO {"server_id":"NHERE","version":"2.14.0","tls_required":true}`+"\r\n")
			c.Close()
		}
	}()
	port := netip.MustParseAddrPort(ln.Addr().String()).Port()
	public := []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("203.0.113.7"), port)}
	for id, refused := range map[string]bool{"NHERE": true, "NELSEWHERE": false, "": false} {
		if err := localBroker(t.Context(), id, public, nil); (err != nil) != refused {
			t.Errorf("connected to %q: %v", id, err)
		}
	}
}
