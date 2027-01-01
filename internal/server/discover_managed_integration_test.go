package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// An endpoint that left the network keeps being ours: Discover knows it by
// the cards it reported, not only by an address somebody else may have now.
func TestDiscoverKnowsEndpointsByTheirCards(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	ctx := context.Background()
	laptop, other, reporter := ids[0], ids[1], ids[2]
	n := rand.IntN(1 << 24)
	mac := func(kind byte) string {
		return fmt.Sprintf("a4:83:%02x:%02x:%02x:%02x", kind, n>>16&255, n>>8&255, n&255)
	}
	left, moved, shared, foreign := mac(1), mac(2), mac(3), mac(4)
	report := func(agent, sensor, data string) {
		t.Helper()
		if err := st.UpsertSensorData(ctx, agent, sensor, time.Now(), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	// The laptop's card that is off now, one that is up, and an adapter that
	// a program gives the same address on every machine.
	report(laptop, "network", fmt.Sprintf(`[{"name":"wlan0","mac":%q},{"name":"eth0","mac":%q,"addresses":["10.9.0.5/24"]},{"name":"vpn0","mac":%q}]`, left, moved, shared))
	report(other, "network", fmt.Sprintf(`[{"name":"vpn0","mac":%q},{"name":"lo"}]`, shared))
	report(reporter, "neighbors", fmt.Sprintf(`[{"ip":"10.9.0.5","mac":%q,"interface":"eth0"},{"ip":"10.9.0.6","mac":%q,"interface":"eth0"},{"ip":"10.9.0.7","mac":%q,"interface":"eth0"}]`, moved, shared, foreign))
	if _, err := st.ObserveNetworkDevices(ctx, []store.NetworkDevice{{MAC: left, IP: "10.9.0.9", SeenBy: []string{}, LastSeen: time.Now().Add(-48 * time.Hour)}}); err != nil {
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
	for _, m := range []string{left, moved} {
		if h := found[m]; !h.Managed || h.AgentID != laptop || h.Hostname != "ring-"+laptop {
			t.Errorf("the laptop's card is listed as %+v", h)
		}
	}
	if !found[left].Absent {
		t.Error("the card that is off the network is not shown as gone")
	}
	for _, m := range []string{shared, foreign} {
		if h, ok := found[m]; !ok || h.Managed {
			t.Errorf("%s is listed as %+v", m, h)
		}
	}
}

// A laptop that was installed again has a new record beside its quiet old one,
// and one that was retired by hand is no longer ours.
func TestDiscoverCardsOfRetiredEndpoints(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	ctx := context.Background()
	older, newer, givenUp := ids[0], ids[1], ids[2]
	n := rand.IntN(1 << 24)
	mac := func(kind byte) string {
		return fmt.Sprintf("a4:84:%02x:%02x:%02x:%02x", kind, n>>16&255, n>>8&255, n&255)
	}
	again, quiet, retired := mac(1), mac(2), mac(3)
	for agent, cards := range map[string][]string{older: {again, quiet}, newer: {again}, givenUp: {retired}} {
		var list []map[string]string
		for _, m := range cards {
			list = append(list, map[string]string{"name": "eth0", "mac": m})
		}
		raw, _ := json.Marshal(list)
		if err := st.UpsertSensorData(ctx, agent, "network", time.Now(), raw); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.SetAgentManaged(ctx, older, false, "offline"); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAgentManaged(ctx, givenUp, false, "retired by hand"); err != nil {
		t.Fatal(err)
	}
	hosts := []discoveredHost{{MAC: again}, {MAC: quiet}, {MAC: retired}}
	s.markOwnCards(ctx, hosts)
	for i, want := range []string{newer, older, ""} {
		if h := hosts[i]; h.AgentID != want || h.Managed != (want != "") {
			t.Errorf("card %d is listed as %+v, want endpoint %q", i, h, want)
		}
	}
}

// An endpoint retired after the survey was made does not stop the survey from
// being edited, but a retired one cannot be added.
func TestSurveyKeepsARetiredEndpoint(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	ctx := context.Background()
	if err := st.SetAgentManaged(ctx, ids[1], false, "test"); err != nil {
		t.Fatal(err)
	}
	n := store.NetworkSurvey{AgentIDs: ids[:2], AllowOffLink: true}
	for what, prev := range map[string]*store.NetworkSurvey{"kept": {AgentIDs: ids[:2]}, "added": {AgentIDs: ids[:1]}, "new": nil} {
		problem, err := s.checkSurveyAgents(ctx, n, prev)
		if err != nil {
			t.Fatal(err)
		}
		if (problem == "") != (what == "kept") {
			t.Errorf("a retired endpoint, %s: %q", what, problem)
		}
	}
}
