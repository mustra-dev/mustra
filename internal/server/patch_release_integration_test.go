package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func (f *patchDeployAuditFixture) release(t *testing.T, runID string) (int, releaseDeploymentResponse) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/patches/deployments/"+runID+"/release", nil)
	r.SetPathValue("id", runID)
	w := httptest.NewRecorder()
	f.s.handleReleaseDeployment(w, r.WithContext(auth.WithUser(r.Context(), f.user)))
	var resp releaseDeploymentResponse
	if w.Code == http.StatusOK {
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
	}
	return w.Code, resp
}

// heldPatchRun is a scheduled run in which one endpoint failed its health
// check while two others waited for their window.
func heldPatchRun(t *testing.T, f *patchDeployAuditFixture) (schedID, runID string, waiting []string) {
	t.Helper()
	ctx := context.Background()
	past := time.Now().UTC().Add(-time.Minute)
	schedID, runID = idgen.New("psched-"), idgen.New("run-")
	if _, err := f.st.CreatePatchSchedule(ctx, store.PatchSchedule{ID: schedID, Name: schedID, TargetSite: f.site,
		Kind: "daily", TimeOfDay: "03:00", Enabled: true, NextRunAt: &past, CreatedBy: f.user.Username}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeletePatchSchedule(context.Background(), schedID) })
	if err := f.st.RecordPatchJobRun(ctx, store.PatchJobRun{ID: runID, ScheduleID: schedID, ScheduleName: schedID,
		TargetDesc: "site " + f.site, AgentCount: 3, TriggeredBy: "scheduler"}); err != nil {
		t.Fatal(err)
	}
	startPatchJob(t, f.st, runID, f.agent)
	for range 2 {
		id := idgen.New("agt-")
		if err := f.st.UpsertOnRegister(ctx, id, proto.AgentInfo{Hostname: "held-" + id, OS: "linux", Arch: "amd64", Site: f.site}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteAgent(context.Background(), id) })
		act := idgen.New("act-")
		if err := f.st.StartAgentActionWithStatus(ctx, store.AgentAction{ID: act, AgentID: id, Kind: "patch_apply", RunID: runID}, "waiting", "window closed"); err != nil {
			t.Fatal(err)
		}
		if err := f.st.SetActionRestart(ctx, act, "if_required", 15); err != nil {
			t.Fatal(err)
		}
		waiting = append(waiting, id)
	}
	f.s.reportPatchHealthFailure(ctx, f.agent, "web-01", runID, "failed", "did not come back")
	return schedID, runID, waiting
}

// A failed health check holds the schedule as well as the run: it skips
// its firing, keeping its cadence, and fires again once released.
func TestFailedHealthCheckHoldsScheduleUntilReleased(t *testing.T) {
	f := newPatchDeployAuditFixture(t)
	ctx := context.Background()
	schedID, runID, waiting := heldPatchRun(t, f)

	sched, err := f.st.GetPatchSchedule(ctx, schedID)
	if err != nil || sched.HeldRunID != runID {
		t.Fatalf("schedule not held: %+v %v", sched, err)
	}
	f.s.runDuePatchSchedules(ctx)
	sched, _ = f.st.GetPatchSchedule(ctx, schedID)
	if sched.LastRunAt != nil || !sched.Enabled || sched.NextRunAt == nil || !sched.NextRunAt.After(time.Now()) {
		t.Fatalf("held schedule should skip to its next time without running: %+v", sched)
	}

	code, resp := f.release(t, runID)
	if code != http.StatusOK || len(resp.Released) != 2 || len(resp.StillHeld) != 0 || resp.Schedule != schedID {
		t.Fatalf("release: %d %+v", code, resp)
	}
	for _, id := range waiting {
		a := actionFor(t, f.st, runID, id)
		if a.Status != "waiting" || a.FinishedAt != nil {
			t.Errorf("released job is %q, finished %v", a.Status, a.FinishedAt)
		}
		if mode, warn, err := f.st.ActionRestart(ctx, a.ID); err != nil || mode != "if_required" || warn != 15 {
			t.Errorf("restart choice lost: %q %d %v", mode, warn, err)
		}
	}
	if sched, _ = f.st.GetPatchSchedule(ctx, schedID); sched.HeldRunID != "" || sched.HeldReason != "" {
		t.Errorf("schedule still held: %+v", sched)
	}
	if code, _ := f.release(t, runID); code != http.StatusConflict {
		t.Errorf("second release: %d, want 409", code)
	}
}

// An endpoint that got another patch job while it was held is not given a
// second one; it stays held and can be released when that job is done.
func TestReleaseSkipsEndpointAlreadyPatching(t *testing.T) {
	f := newPatchDeployAuditFixture(t)
	ctx := context.Background()
	_, runID, waiting := heldPatchRun(t, f)
	other := startPatchJob(t, f.st, idgen.New("run-"), waiting[0])

	code, resp := f.release(t, runID)
	if code != http.StatusOK || len(resp.Released) != 1 || resp.Released[0] != waiting[1] || resp.StillHeld[waiting[0]] == "" {
		t.Fatalf("release: %d %+v", code, resp)
	}
	if err := f.st.FinishAgentAction(ctx, waiting[0], other, "succeeded", ""); err != nil {
		t.Fatal(err)
	}
	if code, resp = f.release(t, runID); code != http.StatusOK || len(resp.Released) != 1 || resp.Released[0] != waiting[0] {
		t.Fatalf("second release: %d %+v", code, resp)
	}
}

// Jobs cancelled by a person, an aborted rollout's among them, are not
// held: a later release must not bring them back.
func TestCancelledJobsCannotBeReleased(t *testing.T) {
	f := newPatchDeployAuditFixture(t)
	ctx := context.Background()
	_, runID, waiting := heldPatchRun(t, f)
	if _, err := f.st.CancelWaitingRunActions(ctx, runID, "aborted"); err != nil {
		t.Fatal(err)
	}
	if _, resp := f.release(t, runID); len(resp.Released) != 0 {
		t.Fatalf("released cancelled jobs: %+v", resp)
	}
	if a := actionFor(t, f.st, runID, waiting[0]); a.Status != "cancelled" {
		t.Errorf("status %q, want cancelled", a.Status)
	}
}
