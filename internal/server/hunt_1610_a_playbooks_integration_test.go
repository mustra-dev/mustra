package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// With nothing online to run on, a playbook under an approval policy was
// parked "on 0 endpoint(s)", and ran on whatever was online once approved.
func TestAPlaybookRunOnNothingIsNotParked(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	pol := store.ApprovalPolicy{ID: idgen.New("pol-"), Name: idgen.New("all-"), Module: "playbooks", GroupIDs: []string{}, Enabled: true, CreatedBy: "test"}
	if err := f.st.UpsertApprovalPolicy(context.Background(), pol); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteApprovalPolicy(context.Background(), pol.ID) })
	pb := f.playbookBy(f.author.Username, staticGroup(t, f.st, "empty"), `[{"kind":"wait","wait_seconds":1}]`)
	rec := serveGated(s, "POST /api/playbooks/{id}/run", "POST", "/", `{}`, f.author, map[string]string{"id": pb.ID})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), errPlaybookNoTargets.Error()) {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}

// An approval step nobody decided in time is over when its time is, not when
// the next sweep gets to it.
func TestAnExpiredPlaybookApprovalCannotBeGiven(t *testing.T) {
	f := newFindingFixture(t)
	run := f.openRun("["+gateStep+","+quickStep+"]", 1, map[string][]string{f.agent: {"waiting"}})
	past := time.Now().Add(-time.Second)
	if err := f.st.CreatePlaybookPause(f.ctx, store.PlaybookPause{RunID: run, RequestedBy: f.owner.Username, AgentIDs: []string{f.agent}, ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if code := f.decide(run, `{"approve":true}`); code != http.StatusConflict {
		t.Errorf("approved after its time: %d", code)
	}
	list, err := f.st.ExpirePlaybookPauses(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, p := range list {
		found = found || p.RunID == run
	}
	if !found {
		t.Error("it did not expire")
	}
}
