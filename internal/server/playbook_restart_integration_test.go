package server

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// openRun is an unfinished run as the last server process left it: per
// endpoint, the status of each step that has a row.
func (f *findingFixture) openRun(steps string, agents int, rows map[string][]string) string {
	f.t.Helper()
	id := idgen.New("pbr-")
	must := func(err error) {
		f.t.Helper()
		if err != nil {
			f.t.Fatal(err)
		}
	}
	must(f.st.StartPlaybookRun(f.ctx, store.PlaybookRun{ID: id, Name: "cut", AgentCount: agents,
		TriggeredBy: f.owner.Username, Steps: []byte(steps)}))
	for agent, states := range rows {
		for i, state := range states {
			must(f.st.StartPlaybookStep(f.ctx, store.PlaybookStepResult{RunID: id, AgentID: agent, Hostname: agent, StepIndex: i}))
			if state != "running" {
				must(f.st.FinishPlaybookStep(f.ctx, id, agent, i, state, ""))
			}
		}
	}
	return id
}

func (f *findingFixture) pauseAt(run string, step int, agents ...string) {
	f.t.Helper()
	later := time.Now().Add(time.Hour)
	if err := f.st.CreatePlaybookPause(f.ctx, store.PlaybookPause{RunID: run, StepIndex: step,
		RequestedBy: f.owner.Username, AgentIDs: agents, ExpiresAt: &later}); err != nil {
		f.t.Fatal(err)
	}
}

// Nothing went on with a run after a server restart, and nothing closed it:
// it said "running" for ever.
func TestRestartClosesInterruptedPlaybookRuns(t *testing.T) {
	f := newFindingFixture(t)
	a, b := f.agent, f.online("other")
	three := "[" + quickStep + "," + quickStep + "," + quickStep + "]"

	during := f.openRun(three, 2, map[string][]string{a: {"succeeded", "running"}, b: {"succeeded", "succeeded", "succeeded"}})
	between := f.openRun(three, 1, map[string][]string{a: {"succeeded"}})
	unstarted := f.openRun(three, 2, nil)
	unreadable := f.openRun(`{}`, 1, nil)

	f.s.closeInterruptedPlaybookRuns(f.ctx)

	for name, c := range map[string]struct{ run, status string }{
		"during a step": {during, "partial"}, "between two steps": {between, "failed"},
		"before any step": {unstarted, "failed"}, "steps unreadable": {unreadable, "failed"},
	} {
		run, err := f.st.GetPlaybookRun(f.ctx, c.run)
		if err != nil || run == nil {
			t.Fatalf("%s: %v", name, err)
		}
		if run.FinishedAt == nil || run.Status != c.status {
			t.Errorf("%s: %q, finished %v; want %q", name, run.Status, run.FinishedAt, c.status)
		}
	}
	if got := f.stepStates(during, a); !slices.Equal(got, []string{"succeeded", "interrupted", "skipped"}) {
		t.Errorf("cut during a step: %v", got)
	}
	if got := f.stepStates(between, a); !slices.Equal(got, []string{"succeeded", "interrupted", "skipped"}) {
		t.Errorf("cut between steps: %v", got)
	}
}

// A run waiting for an approval still waits after a restart, and the approval
// takes it to the end.
func TestRestartKeepsPlaybookRunsWaitingForApproval(t *testing.T) {
	f := newFindingFixture(t)
	steps := "[" + quickStep + "," + gateStep + "," + quickStep + "]"
	run := f.openRun(steps, 1, map[string][]string{f.agent: {"succeeded", "waiting"}})
	f.pauseAt(run, 1, f.agent)

	f.s.closeInterruptedPlaybookRuns(f.ctx)

	if got := f.stepStates(run, f.agent); !slices.Equal(got, []string{"succeeded", "waiting"}) {
		t.Fatalf("after the restart: %v", got)
	}
	if code := f.decide(run, `{"approve":true}`); code != http.StatusOK {
		t.Fatalf("approval: %d", code)
	}
	if got := f.ended(run); got.Status != "succeeded" {
		t.Errorf("run is %q", got.Status)
	}
}

// With two approval steps pending, a decision that does not say which is
// refused rather than guessed, and one that does decides only that one.
func TestPlaybookDecisionNamesItsStep(t *testing.T) {
	f := newFindingFixture(t)
	b := f.online("ahead")
	run := f.openRun("["+gateStep+","+gateStep+"]", 2, map[string][]string{f.agent: {"waiting"}, b: {"skipped", "waiting"}})
	f.pauseAt(run, 0, f.agent)
	f.pauseAt(run, 1, b)
	if code := f.decide(run, `{"approve":true}`); code != http.StatusConflict {
		t.Fatalf("undirected decision: %d, want 409", code)
	}
	if code := f.decide(run, `{"approve":true,"step_index":7}`); code != http.StatusNotFound {
		t.Errorf("a step without an approval: %d, want 404", code)
	}
	if code := f.decide(run, `{"approve":false,"step_index":1}`); code != http.StatusOK {
		t.Fatalf("directed decision: %d", code)
	}
	p, err := f.st.GetPlaybookPauseAt(f.ctx, run, 0)
	if err != nil || p == nil || p.State != "pending" {
		t.Errorf("the other step: %+v, %v", p, err)
	}
}

func TestPlaybookTally(t *testing.T) {
	steps := []playbookStep{{Kind: "wait", OnFailure: "continue"}, {Kind: "approval", OnFailure: "continue"}, {Kind: "wait"}}
	for name, c := range map[string]struct {
		states      []string
		ok, waiting int
	}{
		"through":              {[]string{"succeeded", "succeeded", "succeeded"}, 1, 0},
		"an expected failure":  {[]string{"failed", "succeeded", "succeeded"}, 1, 0},
		"approval refused":     {[]string{"succeeded", "failed", "skipped"}, 0, 0},
		"last step skipped":    {[]string{"succeeded", "succeeded", "skipped"}, 1, 0},
		"last step failed":     {[]string{"succeeded", "succeeded", "failed"}, 0, 0},
		"waiting":              {[]string{"succeeded", "waiting"}, 0, 1},
		"interrupted":          {[]string{"interrupted", "skipped", "skipped"}, 0, 0},
		"stopped part the way": {[]string{"succeeded"}, 0, 0},
	} {
		var rows []store.PlaybookStepResult
		for i, s := range c.states {
			rows = append(rows, store.PlaybookStepResult{AgentID: "a", StepIndex: i, Status: s})
		}
		if ok, waiting := playbookTally(steps, rows); ok != c.ok || waiting != c.waiting {
			t.Errorf("%s: %d through, %d waiting; want %d, %d", name, ok, waiting, c.ok, c.waiting)
		}
	}
}
