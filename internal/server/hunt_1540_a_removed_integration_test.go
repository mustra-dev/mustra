package server

import (
	"net/http"
	"testing"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A static group keeps the name of an endpoint that was removed. The others
// in it are woken all the same, with their password remembered.
func TestRememberingAWakePasswordForAGroupWithARemovedEndpoint(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	f.sleeping(f.ids[1], f.ids[2])
	group := staticGroup(t, f.st, "lab", f.ids[1], f.ids[2])
	if err := f.st.DeleteAgent(t.Context(), f.ids[1]); err != nil {
		t.Fatal(err)
	}
	who, _ := f.person(nil, auth.PermEndpointsWake, auth.PermFleetRead)
	rec := serveGated(s, "POST /api/wake", "POST", "/api/wake", `{"group_id":"`+group+`","secure_on":"aa:bb:cc:dd:ee:01","remember_secure_on":true}`, who, nil)
	if rec.Code != http.StatusOK && rec.Code != http.StatusAccepted {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if got := f.broker.secureOnSent(); !got["aa:bb:cc:dd:ee:01"] {
		t.Errorf("sent %v", got)
	}
	saved, err := f.st.WakePasswords(t.Context(), f.ids)
	if err != nil || len(saved) != 1 || saved[f.ids[2]] == "" {
		t.Errorf("remembered %v, %v", saved, err)
	}
}

// Every open console drops a removed endpoint at once.
func TestRemovingAnEndpointReachesOpenConsoles(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	s.agentHubKick = make(chan struct{}, 1)
	admin := &store.User{ID: "usr-admin", Username: "admin", IsAdmin: true, Active: true}
	if rec := serveGated(s, "DELETE /api/agents/{id}", "DELETE", "/", "", admin, map[string]string{"id": f.ids[0]}); rec.Code != http.StatusNoContent {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(s.agentHubKick) != 1 {
		t.Error("the list of endpoints was not sent again")
	}
}
