package server

import (
	"context"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// A patch job whose window opened while its endpoint was off expired with
// "the maintenance window did not open".
func TestPatchJobThatWaitedForItsEndpointSaysSo(t *testing.T) {
	f := newLeftOutFixture(t)
	ctx := context.Background()
	id, act := f.agent, idgen.New("act-")
	f.sql(`UPDATE agents SET last_heartbeat = now() - interval '2 days' WHERE agent_id = $1`, id)
	if _, err := f.st.ClaimPatchAction(ctx, store.AgentAction{ID: act, AgentID: id, Kind: "patch_apply", RequestedBy: "t"}, "waiting", "Waiting for maintenance window Nights"); err != nil {
		t.Fatal(err)
	}
	look := func() (status, detail string) {
		t.Helper()
		f.s.invalidateWindowGate()
		f.s.releaseWaitingPatches(ctx)
		list, err := f.st.ListAgentActions(ctx, id, 10)
		if err != nil || len(list) != 1 {
			t.Fatal(list, err)
		}
		return list[0].Status, list[0].Detail
	}
	if status, detail := look(); status != "waiting" || detail != patchWaitsOffline {
		t.Errorf("window open, endpoint off: %s, %q", status, detail)
	}
	f.sql(`UPDATE agent_actions SET started_at = now() - interval '25 hours' WHERE id = $1`, act)
	if status, detail := look(); status != "expired" || !strings.Contains(detail, "come online") {
		t.Errorf("after a day: %s, %q", status, detail)
	}
}
