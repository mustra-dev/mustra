package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// An address is lent. When an endpoint has left, the next device to get it by
// DHCP is not that endpoint: it was listed as managed under its name, and
// nobody was told that it appeared.
func TestDiscoverDoesNotKnowDevicesByAnAddressTheEndpointLeft(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	ctx := context.Background()
	gone, givenUp, here := ids[0], ids[1], ids[2]
	// A heartbeat only ever moves forward, so the one that is gone starts anew.
	if err := st.DeleteAgent(ctx, gone); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertOnRegister(ctx, gone, proto.AgentInfo{Hostname: "ring-" + gone, OS: "linux", Arch: "amd64", Version: "0.60.0"}); err != nil {
		t.Fatal(err)
	}
	n := rand.IntN(1 << 24)
	mac := func(kind byte) string {
		return fmt.Sprintf("a4:85:%02x:%02x:%02x:%02x", kind, n>>16&255, n>>8&255, n&255)
	}
	ip := func(host int) string { return fmt.Sprintf("10.%d.%d.%d", n>>16&255, n>>8&255, host) }
	for i, agent := range []string{gone, givenUp, here} {
		if err := st.RecordFacts(ctx, proto.Facts{AgentID: agent, OS: "linux", Hostname: "ring-" + agent, IPs: []string{ip(10 + i)}}); err != nil {
			t.Fatal(err)
		}
		if err := st.UpsertSensorData(ctx, agent, "network", time.Now(), []byte(fmt.Sprintf(`[{"name":"eth0","mac":%q}]`, mac(byte(1+i))))); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.RecordHeartbeat(ctx, gone, time.Now().Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAgentManaged(ctx, givenUp, false, "retired by hand"); err != nil {
		t.Fatal(err)
	}
	// Strangers at the two addresses that were left, and the online endpoint
	// behind an address translation or a card it did not report.
	var neighbors []proto.NeighborInfo
	for i := range 3 {
		neighbors = append(neighbors, proto.NeighborInfo{IP: ip(10 + i), MAC: mac(byte(0x11 + i)), Interface: "eth0"})
	}
	neighbors = append(neighbors, proto.NeighborInfo{IP: ip(20), MAC: mac(1), Interface: "eth0"})
	raw, _ := json.Marshal(neighbors)
	if err := st.UpsertSensorData(ctx, here, "neighbors", time.Now(), raw); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.handleDiscover(rec, httptest.NewRequest("GET", "/api/discover", nil))
	var answer discoverResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	found := map[string]discoveredHost{}
	for _, h := range answer.Hosts {
		found[h.MAC] = h
	}
	for m, want := range map[string]string{mac(0x11): "", mac(0x12): "", mac(0x13): here, mac(1): gone} {
		if h, ok := found[m]; !ok || h.AgentID != want || h.Managed != (want != "") || (h.Hostname != "") != h.Managed {
			t.Errorf("%s is listed as %+v, want endpoint %q", m, h, want)
		}
	}

	agents, err := st.ListAgents(ctx, s.staleAfter())
	if err != nil {
		t.Fatal(err)
	}
	surveyed, _ := json.Marshal(proto.NetSurveyDevice{})
	byIP, names := managedAddresses(agents)
	devices := mergeSurveyDevices(nil, []store.NetworkSurveyDevice{{Key: mac(0x11), MAC: mac(0x11), IP: ip(10), Device: surveyed, AgentID: here}}, names, byIP)
	s.markOwnCards(ctx, devices)
	if devices[0].Managed {
		t.Errorf("a surveyed stranger is listed as %+v", devices[0])
	}
}
