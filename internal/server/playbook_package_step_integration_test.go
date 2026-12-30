package server

import (
	"testing"
	"github.com/mustra-dev/mustra/internal/store"
)

// A published package's step ends as its job did, and only "failed" counted
// against the endpoint: a run whose package timed out was a success.
func TestPlaybookTallyCountsEveryUnfinishedJob(t *testing.T) {
	steps := []playbookStep{{Kind: "package"}, {Kind: "wait"}}
	carryOn := []playbookStep{{Kind: "package", OnFailure: "continue"}, {Kind: "wait"}}
	for _, status := range []string{"timed_out", "expired", "cancelled", "interrupted", "unsupported"} {
		rows := []store.PlaybookStepResult{{AgentID: "a", StepIndex: 0, Status: status}, {AgentID: "a", StepIndex: 1, Status: "skipped"}}
		if ok, waiting := playbookTally(steps, rows); ok != 0 || waiting != 0 {
			t.Errorf("%s: %d through, %d waiting; want neither", status, ok, waiting)
		}
		if status == stepInterrupted {
			continue // the server's own word for a walk it lost; never survivable
		}
		rows[1].Status = "succeeded"
		if ok, _ := playbookTally(carryOn, rows); ok != 1 {
			t.Errorf("%s with carry on: not counted as through", status)
		}
	}
}

