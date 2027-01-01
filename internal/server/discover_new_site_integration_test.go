package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// The first endpoint at another site shows a whole network nobody has seen.
// Each device there raised a notification of its own.
func TestDevicesOfANewSiteRaiseOneAlert(t *testing.T) {
	f := newMCPFixture(t)
	forget := func() { mdmTestExec(t, `DELETE FROM network_devices WHERE mac LIKE '00:1b:21:77:%'`) }
	forget()
	t.Cleanup(forget)
	report := func(from, to int) {
		t.Helper()
		var seen []proto.NeighborInfo
		for i := from; i <= to; i++ {
			seen = append(seen, proto.NeighborInfo{IP: fmt.Sprintf("198.51.100.%d", i), MAC: fmt.Sprintf("00:1b:21:77:00:%02x", i)})
		}
		data, _ := json.Marshal(seen)
		msg, _ := json.Marshal(proto.SensorSnapshot{AgentID: f.agent, Sensor: proto.SensorNeighbors, Timestamp: time.Now(), Data: data})
		if err := f.s.ingestSensorMessage(f.ctx, &ingestItem{subject: bnats.AgentSensor(f.agent, string(proto.SensorNeighbors)), data: msg, at: time.Now()}); err != nil {
			t.Fatal(err)
		}
		f.s.discoverPass(f.ctx)
	}
	alerts := func(since time.Time) []string {
		t.Helper()
		list, _, err := f.st.ListNotifications(f.ctx, "", 200)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, n := range list {
			if n.Link == "/discover" && !n.CreatedAt.Before(since) {
				out = append(out, n.Title)
			}
		}
		return out
	}

	report(1, 1) // there is a baseline from here on
	start := time.Now()
	report(1, 31)
	if got := alerts(start); len(got) != 1 || !strings.HasPrefix(got[0], "30 new devices") {
		t.Errorf("30 new devices raised %d alerts: %q", len(got), got)
	}
	start = time.Now()
	report(1, 33)
	if got := alerts(start); len(got) != 2 {
		t.Errorf("2 new devices raised %d alerts: %q", len(got), got)
	}
}
