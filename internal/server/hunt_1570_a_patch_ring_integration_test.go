package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A patch ring was sent before the rollout said so. When that could not be
// saved, the next step sent the ring again.
func TestAPatchRingIsSavedBeforeItIsSent(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
	params, _ := json.Marshal(patchRolloutParams{TargetAgents: f.ids[:2], RequestedBy: who.Username})
	r := &store.RingRollout{ID: idgen.New("roll-"), Kind: "patch", SourceID: idgen.New("src-"), SourceName: "saved first", Status: "running", CreatedBy: who.Username, Params: params,
		Rings: []store.RolloutRing{{Ring: store.Ring{Name: "Everybody", Percent: 100}, State: "pending", AgentIDs: []string{}}}}
	if _, err := f.st.CreateRingRollout(ctx, *r); err != nil {
		t.Fatal(err)
	}
	sent := func() (n int) {
		f.broker.mu.Lock()
		defer f.broker.mu.Unlock()
		for _, id := range f.ids {
			n += len(f.broker.sent[id])
		}
		return n
	}
	mdmTestExec(t, `CREATE OR REPLACE FUNCTION test_refuse_save() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION 'no space left' USING ERRCODE = '53100'; END $$`)
	mdmTestExec(t, `CREATE TRIGGER test_refuse_save BEFORE UPDATE ON ring_rollouts FOR EACH ROW
WHEN (NEW.id = '`+r.ID+`') EXECUTE FUNCTION test_refuse_save()`)
	drop := func() { mdmTestExec(t, `DROP TRIGGER IF EXISTS test_refuse_save ON ring_rollouts`) }
	t.Cleanup(drop)
	s.stepRollout(ctx, r.ID)
	if n := sent(); n != 0 {
		t.Errorf("%d commands went out for a ring that is not on record", n)
	}
	drop()
	s.stepRollout(ctx, r.ID)
	if n := sent(); n != 2 {
		t.Errorf("%d commands for two endpoints, want one each", n)
	}
	got := f.rollout(r.ID)
	if got.Status != "running" || got.Rings[0].State != "running" || got.Rings[0].RunID == "" {
		t.Errorf("the rollout: %+v", got)
	}
	counts, err := f.st.RunOutcomeCounts(ctx, []string{got.Rings[0].RunID})
	if c := counts[got.Rings[0].RunID]; err != nil || c["failed"] != 0 || len(c) == 0 {
		t.Errorf("the ring's run: %v %v, want two jobs and none refused", c, err)
	}
}
