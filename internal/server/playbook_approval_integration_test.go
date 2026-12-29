package server

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// waitingAt waits until n endpoints wait for a decision on a run's step.
func (f *findingFixture) waitingAt(runID string, step, n int) {
	f.t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(50 * time.Millisecond) {
		p, err := f.st.GetPlaybookPause(f.ctx, runID)
		if err != nil {
			f.t.Fatal(err)
		}
		if p != nil && p.State == "pending" && p.StepIndex == step && len(p.AgentIDs) == n {
			return
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("%d endpoint(s) never waited at step %d: %+v", n, step, p)
		}
	}
}

func (f *findingFixture) decide(runID, body string) int {
	f.t.Helper()
	return f.route(f.approver, "POST /api/playbook-approvals/{id}", runID, body).Code
}

// ended waits for a run to finish.
func (f *findingFixture) ended(runID string) store.PlaybookRun {
	f.t.Helper()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(50 * time.Millisecond) {
		run, err := f.st.GetPlaybookRun(f.ctx, runID)
		if err != nil || run == nil {
			f.t.Fatalf("run: %v", err)
		}
		if run.FinishedAt != nil {
			return *run
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("the run never finished: %q", run.Status)
		}
	}
}

// idle waits until nothing walks a playbook: a run lets go of it a moment after
// its last endpoint has stopped.
func (f *findingFixture) idle(pb store.Playbook) {
	f.t.Helper()
	for deadline := time.Now().Add(time.Minute); f.s.runs.running(playbookClaim(pb.ID)); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			f.t.Fatal("the playbook is still running")
		}
	}
}

func (f *findingFixture) stepStates(runID, agentID string) []string {
	f.t.Helper()
	rows, err := f.st.ListPlaybookStepResults(f.ctx, runID)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		if r.AgentID == agentID {
			out = append(out, r.Status)
		}
	}
	return out
}

func (f *findingFixture) launch(pb store.Playbook) string {
	f.t.Helper()
	id, _, err := f.s.launchPlaybookOn(f.ctx, pb, f.owner.Username, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

const (
	quickStep = `{"kind":"wait"}`
	gateStep  = `{"kind":"approval"}`
)

// A playbook with two approval steps asks twice, and takes every endpoint
// through both: the second was never asked about, and the endpoints behind the
// first to reach it were dropped.
func TestPlaybookAsksAtEveryApprovalStep(t *testing.T) {
	f := newFindingFixture(t)
	second := f.online("second")
	pb := f.playbook(f.staticGroup(f.agent, second), "["+quickStep+","+gateStep+","+quickStep+","+gateStep+","+quickStep+"]")
	run := f.launch(pb)
	f.waitingAt(run, 1, 2)
	if code := f.decide(run, `{"approve":true}`); code != 200 {
		t.Fatalf("first approval: %d", code)
	}
	f.waitingAt(run, 3, 2)
	if code := f.decide(run, `{"approve":true}`); code != 200 {
		t.Fatalf("second approval: %d", code)
	}
	if got := f.ended(run); got.Status != "succeeded" {
		t.Errorf("run is %q", got.Status)
	}
	for _, id := range []string{f.agent, second} {
		if got := f.stepStates(run, id); !slices.Equal(got, []string{"succeeded", "succeeded", "succeeded", "succeeded", "succeeded"}) {
			t.Errorf("%s: %v", id, got)
		}
	}
}

// Five endpoints walk at once, so the sixth reaches the approval step after
// the others were approved. It goes on with them, rather than wait for a
// decision nobody is asked for.
func TestPlaybookEndpointReachingAnApprovedStepGoesOn(t *testing.T) {
	f := newFindingFixture(t)
	members := []string{f.agent}
	for range playbookConcurrency {
		members = append(members, f.online("walker"))
	}
	pb := f.playbook(f.staticGroup(members...), `[{"kind":"wait","wait_seconds":2},`+gateStep+`,`+quickStep+`]`)
	run := f.launch(pb)
	f.waitingAt(run, 1, playbookConcurrency)
	if code := f.decide(run, `{"approve":true}`); code != 200 {
		t.Fatalf("approval: %d", code)
	}
	if got := f.ended(run); got.Status != "succeeded" {
		t.Errorf("run is %q", got.Status)
	}
	for _, id := range members {
		if got := f.stepStates(run, id); !slices.Equal(got, []string{"succeeded", "succeeded", "succeeded"}) {
			t.Errorf("%s: %v", id, got)
		}
	}
}

// While a run waits, its playbook can be started again. Approving the first one
// then would take endpoints through both at once, so it has to wait.
func TestApprovalWaitsForAnotherRunOfThePlaybook(t *testing.T) {
	f := newFindingFixture(t)
	pb := f.playbook(f.staticGroup(f.agent), "["+gateStep+","+quickStep+"]")
	first := f.launch(pb)
	f.waitingAt(first, 0, 1)
	f.idle(pb)
	pb.Steps = []byte(`[{"kind":"wait","wait_seconds":8},` + quickStep + `]`)
	second := f.launch(pb)
	w := f.route(f.approver, "POST /api/playbook-approvals/{id}", first, `{"approve":true}`)
	if w.Code != 409 || !strings.Contains(w.Body.String(), "started again") {
		t.Fatalf("approved into a running playbook: %d %s", w.Code, w.Body)
	}
	f.waitingAt(first, 0, 1) // still to be decided
	f.ended(second)
	f.idle(pb)
	if code := f.decide(first, `{"approve":true}`); code != 200 {
		t.Fatalf("approval once it had finished: %d", code)
	}
	if got := f.ended(first); got.Status != "succeeded" {
		t.Errorf("run is %q", got.Status)
	}
}

// parkedRun is a run as the database has it when one endpoint failed its first
// step and the other waits for approval.
func (f *findingFixture) parkedRun(failed, waiting string) string {
	f.t.Helper()
	run := store.PlaybookRun{ID: idgen.New("pbr-"), Name: "parked", AgentCount: 2, TriggeredBy: f.owner.Username,
		Steps: []byte("[" + quickStep + "," + gateStep + "," + quickStep + "]")}
	must := func(err error) {
		f.t.Helper()
		if err != nil {
			f.t.Fatal(err)
		}
	}
	must(f.st.StartPlaybookRun(f.ctx, run))
	row := func(id string, step int) store.PlaybookStepResult {
		return store.PlaybookStepResult{RunID: run.ID, AgentID: id, Hostname: id, StepIndex: step}
	}
	must(f.st.StartPlaybookStep(f.ctx, row(failed, 0)))
	must(f.st.FinishPlaybookStep(f.ctx, run.ID, failed, 0, "failed", "no"))
	must(f.st.RecordSkippedPlaybookStep(f.ctx, row(failed, 1), "stopped"))
	must(f.st.RecordSkippedPlaybookStep(f.ctx, row(failed, 2), "stopped"))
	must(f.st.StartPlaybookStep(f.ctx, row(waiting, 0)))
	must(f.st.FinishPlaybookStep(f.ctx, run.ID, waiting, 0, "succeeded", ""))
	must(f.st.StartPlaybookStep(f.ctx, row(waiting, 1)))
	must(f.st.FinishPlaybookStep(f.ctx, run.ID, waiting, 1, "waiting", ""))
	must(f.st.CreatePlaybookPause(f.ctx, store.PlaybookPause{RunID: run.ID, StepIndex: 1, RequestedBy: f.owner.Username, AgentIDs: []string{waiting}}))
	must(f.st.SetPlaybookRunStatus(f.ctx, run.ID, "awaiting_approval"))
	return run.ID
}

// An endpoint that failed before the approval step still counts once the rest
// are approved: the run said "succeeded".
func TestApprovedPlaybookRunCountsEarlierFailures(t *testing.T) {
	f := newFindingFixture(t)
	run := f.parkedRun(f.online("fails"), f.agent)
	if code := f.decide(run, `{"approve":true}`); code != 200 {
		t.Fatalf("approval: %d", code)
	}
	if got := f.ended(run); got.Status != "partial" {
		t.Errorf("run is %q, want partial", got.Status)
	}
}
