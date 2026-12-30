package server

import (
	"slices"
	"testing"
	"time"
)

// waitFixture runs the wait step quickly on an endpoint whose heartbeat and
// boot time the test moves.
func waitFixture(t *testing.T) (*findingFixture, func(sql string, args ...any)) {
	f := newFindingFixture(t)
	poll, settle := waitPoll, waitSettle
	waitPoll, waitSettle = 50*time.Millisecond, time.Minute
	t.Cleanup(func() { waitPoll, waitSettle = poll, settle })
	exec := (&softwareRolloutFixture{t: t}).exec
	return f, func(sql string, args ...any) { exec(sql, append([]any{f.agent}, args...)...) }
}

const waitOnline = `{"kind":"wait","wait_for_online":true,"timeout_seconds":120}`

func (f *findingFixture) stillWaiting(run string) {
	f.t.Helper()
	time.Sleep(700 * time.Millisecond)
	if got := f.stepStates(run, f.agent); !slices.Contains(got, "running") {
		f.t.Fatalf("the wait ended before the restart: %v", got)
	}
}

// "Wait until it checks in again" accepted the next heartbeat of an endpoint
// that had not gone down yet, and the steps after it judged the old state.
func TestPlaybookWaitIsNotEndedByAnEndpointAboutToRestart(t *testing.T) {
	beat := `UPDATE agents SET last_heartbeat = now() + interval '1 second' WHERE agent_id = $1`
	t.Run("new boot time", func(t *testing.T) {
		f, set := waitFixture(t)
		set(`UPDATE agents SET boot_time = now() - interval '9 days' WHERE agent_id = $1`)
		run := f.launch(f.playbook(f.staticGroup(f.agent), "["+waitOnline+"]"))
		set(beat)
		f.stillWaiting(run)
		// Uptime is whole seconds: the same boot moves by one.
		set(`UPDATE agents SET boot_time = boot_time + interval '1 second' WHERE agent_id = $1`)
		f.stillWaiting(run)
		set(`UPDATE agents SET boot_time = now() WHERE agent_id = $1`)
		set(beat)
		if got := f.ended(run); got.Status != "succeeded" {
			t.Errorf("run is %q", got.Status)
		}
	})
	// A container's boot time is its host's.
	t.Run("went away and came back", func(t *testing.T) {
		f, set := waitFixture(t)
		run := f.launch(f.playbook(f.staticGroup(f.agent), "["+waitOnline+"]"))
		set(beat)
		f.stillWaiting(run)
		set(`UPDATE agents SET last_heartbeat = now() - interval '1 hour' WHERE agent_id = $1`)
		f.stillWaiting(run)
		set(beat)
		if got := f.ended(run); got.Status != "succeeded" {
			t.Errorf("run is %q", got.Status)
		}
	})
	t.Run("never restarts", func(t *testing.T) {
		f, set := waitFixture(t)
		waitSettle = 2 * time.Second
		run := f.launch(f.playbook(f.staticGroup(f.agent), "["+waitOnline+"]"))
		set(`UPDATE agents SET last_heartbeat = now() + interval '1 minute' WHERE agent_id = $1`)
		f.stillWaiting(run)
		if got := f.ended(run); got.Status != "succeeded" {
			t.Errorf("run is %q", got.Status)
		}
	})
}
