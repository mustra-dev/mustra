package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/patchpolicy"
	"github.com/mustra-dev/mustra/internal/store"
)

// A briefing gets three attempts at an endpoint. One that had no chance of
// installing anything used one up, so an endpoint with a weekly maintenance
// window was given up on before its window ever opened.
func TestAutomaticPatchingKeepsItsAttemptsForWhenItCanPatch(t *testing.T) {
	s, st, agent := threatRemediationFixture(t, "1.8.0")
	ctx := context.Background()
	brief := idgen.New("kev-test-")
	set := &threatSet{briefs: []threatBriefing{{ID: brief, Kind: "kev", Title: brief}},
		endpoints: map[string][]threatEndpoint{brief: {
			{AgentID: agent, Hostname: agent, OS: "linux", Online: true, Status: "vulnerable", Packages: []string{"libssl3t64"}}}}}
	cfg, _ := json.Marshal(threatAutoRemediation{Enabled: true})
	if err := st.SetSetting(ctx, settingThreatAutoRemediation, string(cfg), "test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.SyncThreatExposures(context.Background(), map[string][]string{})
		_ = st.SetSetting(context.Background(), settingThreatAutoRemediation, "", "test")
	})
	attempts := func() int {
		t.Helper()
		s.remediateThreats(ctx, set)
		ex, err := st.SyncThreatExposures(ctx, map[string][]string{brief: {agent}})
		if err != nil {
			t.Fatal(err)
		}
		return ex[brief][agent].Attempts
	}
	window := func(opens time.Time) {
		t.Helper()
		id := "mw-" + agent
		if err := st.UpsertMaintenanceWindow(ctx, store.MaintenanceWindow{ID: id, Name: id, Enabled: true, GroupIDs: []string{staticGroup(t, st, "window", agent)},
			Weekdays: []int{int(opens.Weekday())}, StartTime: opens.Format("15:04"), DurationMinutes: 60, Timezone: "UTC", AppliesTo: []string{"patch"}, CreatedBy: "test"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteMaintenanceWindow(context.Background(), id) })
		s.invalidateWindowGate()
	}

	window(time.Now().UTC().Add(3 * 24 * time.Hour))
	if n := attempts(); n != 0 {
		t.Errorf("%d attempts with the window three days away", n)
	}
	_ = st.DeleteMaintenanceWindow(ctx, "mw-"+agent)
	s.invalidateWindowGate()

	list := idgen.New("ppl-")
	if err := st.UpsertPatchPolicy(ctx, store.PatchPolicy{ID: list, Name: list, Kind: "allow", Enabled: true, GroupIDs: []string{},
		Rules: patchpolicy.Rules{MinAgeDays: 7}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeletePatchPolicy(context.Background(), list) })
	if n := attempts(); n != 0 {
		t.Errorf("%d attempts while the patch list holds the update back", n)
	}
	if err := st.DeletePatchPolicy(ctx, list); err != nil {
		t.Fatal(err)
	}

	busy := store.AgentAction{ID: idgen.New("act-"), RunID: idgen.New("run-"), AgentID: agent, Kind: "patch_apply", Summary: "by hand"}
	if other, err := st.ClaimPatchAction(ctx, busy, "started", ""); err != nil || other != nil {
		t.Fatal(other, err)
	}
	if n := attempts(); n != 0 {
		t.Errorf("%d attempts while another patch job is running there", n)
	}
	if err := st.FinishAgentAction(ctx, agent, busy.ID, "succeeded", ""); err != nil {
		t.Fatal(err)
	}

	// One that opens within a day is waited for, and is an attempt.
	window(time.Now().UTC().Add(6 * time.Hour))
	if n := attempts(); n != 1 {
		t.Errorf("%d attempts with the window opening today, want 1", n)
	}
	open, err := st.OpenPatchJobs(ctx)
	if err != nil || open[agent].Status != "waiting" {
		t.Errorf("the job is %+v, %v", open[agent], err)
	}
}
