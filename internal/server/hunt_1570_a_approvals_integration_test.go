package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A restart between the approval and the run lost the operation, and its
// request went on saying approved. It is not run again, and it says so.
func TestAnApprovalCutOffByARestartSaysSo(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	until := time.Now().Add(time.Hour)
	request := func(name string) string {
		t.Helper()
		id := idgen.New("apr-")
		if err := f.st.CreateApprovalRequest(ctx, store.ApprovalRequest{ID: id, Module: "deploy", Summary: name + " " + id, Method: "POST", Path: "/x",
			Body: []byte(`{"handler":"nothing"}`), RequestedBy: "asker", ExpiresAt: &until}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	approve := func(id string) {
		t.Helper()
		if ok, err := f.st.DecideApprovalRequest(ctx, id, "approved", "approver", ""); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	waiting, started, done, denied, pending := request("waiting"), request("started"), request("done"), request("denied"), request("pending")
	approve(waiting)
	approve(started)
	if ok, err := f.st.StartApproved(ctx, started); err != nil || !ok {
		t.Fatal(ok, err)
	}
	// A handler may answer with nothing at all.
	approve(done)
	if err := f.st.SetApprovalOutcome(ctx, done, "approved", ""); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.st.DecideApprovalRequest(ctx, denied, "denied", "approver", ""); err != nil || !ok {
		t.Fatal(ok, err)
	}

	s.closeInterruptedApprovals(ctx)
	s.closeInterruptedApprovals(ctx) // a second restart has nothing to add
	for id, want := range map[string]struct{ state, outcome string }{
		waiting: {"failed", approvalNotRun}, started: {"failed", approvalMaybeRun},
		done: {"approved", ""}, denied: {"denied", ""}, pending: {"pending", ""},
	} {
		got, err := f.st.GetApprovalRequest(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != want.state || got.Outcome != want.outcome {
			t.Errorf("%s: %s %q, want %s %q", got.Summary, got.State, got.Outcome, want.state, want.outcome)
		}
		told := 0
		if want.state == "failed" {
			told = 1
		}
		if n := len(f.auditRows("approval.interrupted", got.Summary)); n != told {
			t.Errorf("%s: %d audit rows, want %d", got.Summary, n, told)
		}
		if n := len(f.notified(got.Summary)); n != told {
			t.Errorf("%s: %d notifications, want %d", got.Summary, n, told)
		}
	}
	// What was cut off cannot be started after all.
	if ok, err := f.st.StartApproved(ctx, waiting); err != nil || ok {
		t.Errorf("started after the restart: %v %v", ok, err)
	}
}

// One that runs leaves nothing behind for the next restart to find.
func TestAnApprovalThatRanIsNotCutOff(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	asker, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
	approver, _ := f.person(nil, auth.PermApprovalsDecide)
	until := time.Now().Add(time.Hour)
	body, _ := json.Marshal(parkedRequest{Handler: "deploy.run", Body: json.RawMessage(`{"operation":"nonsense"}`)})
	req := store.ApprovalRequest{ID: idgen.New("apr-"), Module: "deploy", Summary: idgen.New("ran-"), Method: "POST", Path: "/api/deploy/run",
		Body: body, RequestedBy: asker.Username, ExpiresAt: &until}
	if err := f.st.CreateApprovalRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	if rec := serveGated(s, "POST /api/approvals/{id}/decide", "POST", "/", `{"decision":"approve"}`, approver, map[string]string{"id": req.ID}); rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body)
	}
	var got *store.ApprovalRequest
	for range 100 {
		if got, _ = f.st.GetApprovalRequest(ctx, req.ID); got != nil && got.Outcome != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(got.Outcome, "invalid operation") {
		t.Fatalf("the handler was not run: %+v", got)
	}
	s.closeInterruptedApprovals(ctx)
	if after, _ := f.st.GetApprovalRequest(ctx, req.ID); after.Outcome != got.Outcome {
		t.Errorf("a finished one was closed again: %q", after.Outcome)
	}
}

// approveAndRun runs a parked operation as its approval does, in this
// goroutine, so a test can look at what came of it.
func approveAndRun(t *testing.T, s *Server, req store.ApprovalRequest) {
	t.Helper()
	// Written directly: some tests run one request twice, or after its time.
	mdmTestExec(t, `UPDATE approval_requests SET state = 'approved', run_state = 'waiting' WHERE id = '`+req.ID+`'`)
	s.runApproved(context.Background(), req)
}
