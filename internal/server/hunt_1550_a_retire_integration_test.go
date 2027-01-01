package server

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// An endpoint that is online takes itself back into management with its next
// heartbeat, so retiring it is refused and says why.
func TestRetiringAnOnlineEndpointIsRefused(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	s.agentHubKick = make(chan struct{}, 1)
	ctx := t.Context()
	set := func(id, body string) (int, string) {
		rec := serveGated(s, "POST /api/agents/{id}/managed", "POST", "/api/agents/"+id+"/managed", body, f.author, map[string]string{"id": id})
		return rec.Code, rec.Body.String()
	}
	managed := func(id string) bool {
		t.Helper()
		agents, err := f.st.ListAgents(ctx, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range agents {
			if a.AgentID == id {
				return a.Managed
			}
		}
		t.Fatal("no such endpoint")
		return false
	}
	on, off := f.ids[1], f.ids[2]
	if err := f.st.RecordHeartbeat(ctx, on, time.Now()); err != nil {
		t.Fatal(err)
	}
	if code, body := set(on, `{"managed":false}`); code != http.StatusConflict || !strings.Contains(body, "online") || !managed(on) {
		t.Errorf("retiring an online endpoint: %d %q, managed %v", code, body, managed(on))
	}
	s.live.setAgent(time.Nanosecond, 0, "") // now everything is long offline
	if code, body := set(off, `{"managed":false,"reason":"sold"}`); code != http.StatusOK || managed(off) {
		t.Errorf("retiring one that is off: %d %q", code, body)
	}
	if code, body := set(off, `{"managed":true}`); code != http.StatusOK || !managed(off) {
		t.Errorf("restoring it: %d %q", code, body)
	}
}
