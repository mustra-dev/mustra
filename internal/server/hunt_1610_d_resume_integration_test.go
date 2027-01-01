package server

import (
	"testing"
	"time"
)

// A database that is away for a moment when a decided run goes on left it
// "awaiting approval", with its decision made, until the server restarted.
func TestADecidedPlaybookRunOutlastsADatabaseError(t *testing.T) {
	for name, c := range map[string]struct{ breaks, mends string }{
		"reading the run": {`ALTER TABLE playbook_runs RENAME TO playbook_runs_away`, `ALTER TABLE playbook_runs_away RENAME TO playbook_runs`},
		"recording the decision": {`CREATE FUNCTION test_refuse_run() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'away'; END $$;
			CREATE TRIGGER test_refuse_run BEFORE UPDATE ON playbook_step_results FOR EACH ROW EXECUTE FUNCTION test_refuse_run()`,
			`DROP TRIGGER IF EXISTS test_refuse_run ON playbook_step_results; DROP FUNCTION IF EXISTS test_refuse_run()`},
		"closing the run": {`CREATE FUNCTION test_refuse_run() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'away'; END $$;
			CREATE TRIGGER test_refuse_run BEFORE UPDATE OF finished_at ON playbook_runs FOR EACH ROW EXECUTE FUNCTION test_refuse_run()`,
			`DROP TRIGGER IF EXISTS test_refuse_run ON playbook_runs; DROP FUNCTION IF EXISTS test_refuse_run()`},
	} {
		for _, state := range []string{"approved", "rejected"} {
			t.Run(name+" "+state, func(t *testing.T) {
				f := newFindingFixture(t)
				f.s.playbookRetryEvery = 50 * time.Millisecond
				exec := (&softwareRolloutFixture{t: t}).exec
				run := f.openRun("["+gateStep+","+quickStep+"]", 1, map[string][]string{f.agent: {"waiting"}})
				f.pauseAt(run, 0, f.agent)
				if ok, err := f.st.DecidePlaybookPause(f.ctx, run, 0, state, "test", ""); err != nil || !ok {
					t.Fatal(ok, err)
				}
				exec(c.breaks)
				mended := false
				mend := func() {
					if !mended {
						mended = true
						exec(c.mends)
					}
				}
				defer mend()
				done := make(chan struct{})
				go func() { defer close(done); f.s.resumePlaybookRun(f.ctx, run, 0) }()
				time.Sleep(300 * time.Millisecond)
				mend()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
					t.Fatal("it never went on")
				}
				got, err := f.st.GetPlaybookRun(f.ctx, run)
				if want := map[string]string{"approved": "succeeded", "rejected": "failed"}[state]; err != nil || got.FinishedAt == nil || got.Status != want {
					t.Errorf("run is %q, want %q: %v", got.Status, want, err)
				}
			})
		}
	}
}
