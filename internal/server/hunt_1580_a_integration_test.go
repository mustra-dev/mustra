package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// What an approved operation answered was cut at 800 characters. A triage fix
// reads the run it became from there, and found none in half an answer.
func TestATriageFixFindsItsRunInALongAnswer(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	asker, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
	item := idgen.New("tri-")
	mdmTestExec(t, `INSERT INTO triage_items (id, source, title) VALUES ('`+item+`', 'manual', 'x')`)
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM triage_items WHERE id = '`+item+`'`) })
	until := time.Now().Add(time.Hour)
	parked := func(outcome string) (approval, fix string) {
		t.Helper()
		approval, fix = idgen.New("apr-"), idgen.New("trf-")
		body, _ := json.Marshal(parkedRequest{Handler: "deploy.run", Body: json.RawMessage(`{"operation":"` + strings.Repeat("x", 30) + `"}`)})
		if err := f.st.CreateApprovalRequest(ctx, store.ApprovalRequest{ID: approval, Module: "deploy", Summary: "x", Method: "POST", Path: "/x",
			Body: body, RequestedBy: asker.Username, ExpiresAt: &until}); err != nil {
			t.Fatal(err)
		}
		if ok, err := f.st.DecideApprovalRequest(ctx, approval, "approved", "approver", ""); err != nil || !ok {
			t.Fatal(ok, err)
		}
		if err := f.st.CreateTriageFix(ctx, store.TriageFix{ID: fix, ItemID: item, Kind: "package", RefID: "p", Name: "p", AgentID: f.ids[0], ApprovalID: approval, State: "parked"}); err != nil {
			t.Fatal(err)
		}
		if err := f.st.SetApprovalOutcome(ctx, approval, "approved", outcome); err != nil {
			t.Fatal(err)
		}
		return approval, fix
	}
	skipped := make([]map[string]string, 60)
	for i := range skipped {
		skipped[i] = map[string]string{"hostname": "h", "reason": strings.Repeat("not for this platform ", 5)}
	}
	long, _ := json.Marshal(deployRunResponse{RunID: "run-long", Skipped: skipped, Targets: 1})
	want := map[string]string{}
	for outcome, run := range map[string]string{
		string(long):         "run-long", // cut at what the store keeps
		string(long[:800]):   "run-long", // as recorded before
		`{"run_id":"run-sh`:  "",         // cut inside the ID: not half of one
		`{"run_id":7,"x":1}`: "",
		`it did not run`:     "",
		`{"x":{"run_id":"run-inner"},"run_id":"run-outer","y":"cu`: "run-outer",
		`{"x":{"run_id":"run-inner"},"y":"cu`:                      "",
	} {
		_, fix := parked(outcome)
		want[fix] = run
	}
	fixes, err := s.triageFixesWithRuns(ctx, item)
	if err != nil || len(fixes) != len(want) {
		t.Fatal(len(fixes), err)
	}
	for _, x := range fixes {
		if x.RunID != want[x.ID] {
			t.Errorf("a fix has the run %q, want %q", x.RunID, want[x.ID])
		}
	}
}

// The record of an approved operation keeps as much of the answer as the
// database has room for.
func TestAnApprovalKeepsALongAnswer(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	pkg, _ := f.publishedPackage()
	until, name := time.Now().Add(time.Hour), strings.Repeat("x", 1500)
	body, _ := json.Marshal(parkedRequest{Handler: "deploy.run", Body: json.RawMessage(`{"operation":"install","package_id":"` + pkg + `","agent_ids":["` + f.ids[0] + `"],"parameters":{"` + name + `":"1"}}`)})
	req := store.ApprovalRequest{ID: idgen.New("apr-"), Module: "deploy", Summary: "x", Method: "POST", Path: "/api/deploy/run",
		Body: body, RequestedBy: f.author.Username, ExpiresAt: &until}
	if err := f.st.CreateApprovalRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.st.DecideApprovalRequest(ctx, req.ID, "approved", "approver", ""); err != nil || !ok {
		t.Fatal(ok, err)
	}
	s.runApproved(ctx, req)
	got, err := f.st.GetApprovalRequest(ctx, req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if want := "HTTP 400: unknown parameter " + name; got.State != "failed" || got.Outcome != want {
		t.Errorf("%s: %d characters, want %d: %.200s", got.State, len(got.Outcome), len(want), got.Outcome)
	}
}
