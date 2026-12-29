package agent

import (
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
