package server

import (
	"encoding/json"
	"testing"
	"time"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// An endpoint whose clock is ahead found the device. "Last seen" lay in the
// future, and stayed there after the clock was set right.
func TestDiscoverLastSeenByAClockThatIsAhead(t *testing.T) {
	f := newMCPFixture(t)
	const mac = "0a:1b:2c:3d:4e:5f"
	forget := func() { mdmTestExec(t, `DELETE FROM network_devices WHERE mac = $1`, mac) }
	forget()
	t.Cleanup(forget)
	now := time.Now().UTC().Truncate(time.Second).Add(-time.Minute)
	lastSeen := func() time.Time {
		t.Helper()
		f.s.discoverPass(f.ctx)
		devs, err := f.st.ListNetworkDevices(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range devs {
			if d.MAC == mac {
				return d.LastSeen
			}
		}
		t.Fatal("the device is not on record")
		return time.Time{}
	}
	report := func(clock, sent time.Time, arrived time.Time) {
		t.Helper()
		data, _ := json.Marshal([]proto.NeighborInfo{{IP: "192.0.2.77", MAC: mac}})
		msg, _ := json.Marshal(proto.SensorSnapshot{AgentID: f.agent, Sensor: proto.SensorNeighbors, Timestamp: clock, Data: data})
		if err := f.s.ingestSensorMessage(f.ctx, &ingestItem{subject: bnats.AgentSensor(f.agent, string(proto.SensorNeighbors)), data: msg, at: arrived, sentAt: sent}); err != nil {
			t.Fatal(err)
		}
	}

	// An agent before 1.47.0 does not say when it sent the message.
	report(now.Add(5*time.Hour), time.Time{}, now)
	if got := lastSeen(); !got.Equal(now) {
		t.Errorf("last seen %s, want %s", got, now)
	}
	report(now.Add(5*time.Hour), now.Add(5*time.Hour), now.Add(time.Second))
	if got := lastSeen(); !got.Equal(now.Add(time.Second)) {
		t.Errorf("last seen %s, want %s", got, now.Add(time.Second))
	}

	// What was recorded before this was corrected goes back to the truth with
	// the next report.
	mdmTestExec(t, `UPDATE network_devices SET last_seen = $2 WHERE mac = $1`, mac, now.Add(48*time.Hour))
	if got := lastSeen(); got.After(time.Now()) {
		t.Errorf("last seen %s is still in the future", got)
	}
	// A report that is older than what is known moves nothing back.
	if _, err := f.st.ObserveNetworkDevices(f.ctx, []store.NetworkDevice{{MAC: mac, IP: "192.0.2.77", SeenBy: []string{}, LastSeen: now.Add(-time.Hour)}}); err != nil {
		t.Fatal(err)
	}
	if got := lastSeen(); got.Before(now) {
		t.Errorf("last seen went back to %s", got)
	}
}
