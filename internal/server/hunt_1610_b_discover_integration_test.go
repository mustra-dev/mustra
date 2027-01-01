package server

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// A device that left the network keeps its last address on record, and the
// router has lent that to somebody else since. Asked for its name, DNS answered
// with the other device's, or with none once the lease had ended.
func TestADeviceThatIsGoneKeepsItsName(t *testing.T) {
	s, st, _ := threatRemediationFixture(t, "1.8.0")
	ctx := context.Background()
	const gone, holder, before = "28:70:4e:99:16:01", "28:70:4e:99:16:02", "28:70:4e:99:16:03"
	now := time.Now()
	if _, err := st.ObserveNetworkDevices(ctx, []store.NetworkDevice{
		{MAC: gone, IP: "192.0.2.161", SeenBy: []string{"web-01"}, LastSeen: now.Add(-3 * 24 * time.Hour)},
		{MAC: holder, IP: "192.0.2.162", SeenBy: []string{"web-01"}, LastSeen: now},
		{MAC: before, IP: "192.0.2.162", SeenBy: []string{"web-01"}, LastSeen: now.Add(-3 * time.Hour)},
	}); err != nil {
		t.Fatal(err)
	}
	for _, mac := range []string{gone, holder, before} {
		if err := st.SetNetworkDeviceName(ctx, mac, "was.example"); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.ResetNetworkDeviceNames(ctx); err != nil {
		t.Fatal(err)
	}
	if err := st.SetSetting(ctx, settingDiscoverDNS, fakeDNS(t, dnsNXDomain), "test"); err != nil {
		t.Fatal(err)
	}
	s.lookupDeviceNames(ctx)
	devs, err := st.ListNetworkDevices(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{gone: "was.example", holder: "", before: "was.example"}
	for _, d := range devs {
		if name, ours := want[d.MAC]; ours && d.Name != name {
			t.Errorf("%s: name %q, want %q", d.MAC, d.Name, name)
		}
	}
}
