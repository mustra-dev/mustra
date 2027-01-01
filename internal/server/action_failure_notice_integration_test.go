package server

import (
	"encoding/json"
	"testing"
	"time"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// A playbook can start on "Patch" notifications, so only a patch job may
// raise one.
func TestFailedActionsAreAnnouncedAsWhatTheyWere(t *testing.T) {
	s, ids := sensorIngestFixture(t, 1)
	cons, err := s.consumeActionResults(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer cons.Stop()
	want := map[string]string{
		"patch_apply": "Patch: Patch run failed on an endpoint",
		"evidence":    "Evidence: Evidence collection failed on an endpoint",
		// The person who asked has seen it in the Self Service window.
		"catalog_install": "",
	}
	for kind := range want {
		id := ids[0] + "-" + kind
		if err := s.store.StartAgentAction(t.Context(), store.AgentAction{ID: id, RunID: "run-" + id, AgentID: ids[0], Kind: kind, Summary: "x", RequestedBy: "test"}); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(proto.AgentActionResult{AgentID: ids[0], RunID: "run-" + id, ActionID: id, Kind: kind, Detail: "why " + id})
		if _, err := s.js.Publish(t.Context(), bnats.AgentActionResult(ids[0]), b); err != nil {
			t.Fatal(err)
		}
	}
	// The results are handled in order, so the last one's notification can
	// still be on its way when its action is closed.
	got := map[string]string{}
	conn := testConn(t)
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end) && len(got) < len(want)-1; time.Sleep(50 * time.Millisecond) {
		for kind := range want {
			var said string
			if conn.QueryRow(t.Context(), `SELECT source || ': ' || title FROM notifications WHERE body = $1`, "why "+ids[0]+"-"+kind).Scan(&said) == nil {
				got[kind] = said
			}
		}
	}
	for kind := range want {
		var status string
		if err := conn.QueryRow(t.Context(), `SELECT status FROM agent_actions WHERE id = $1`, ids[0]+"-"+kind).Scan(&status); err != nil || status != "failed" {
			t.Errorf("%s ended as %q (%v)", kind, status, err)
		}
		if got[kind] != want[kind] {
			t.Errorf("%s is announced as %q, want %q", kind, got[kind], want[kind])
		}
	}
}
