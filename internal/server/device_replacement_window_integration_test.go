package server

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// An install waits for the endpoint's maintenance window, often until the
// night. After three hours the replacement called it "no response", finished
// and reported so to the ticket, and the install ran later anyway.
func TestReplacementWaitsForTheMaintenanceWindow(t *testing.T) {
	f := newLeftOut(t)
	ctx := context.Background()
	pkgID, revID := f.publishedPackage()
	pkg, err := f.st.GetSoftwarePackage(ctx, pkgID)
	if err != nil {
		t.Fatal(err)
	}
	rev, err := f.st.GetDeployRevision(ctx, revID)
	if err != nil {
		t.Fatal(err)
	}
	item := func(agent string) store.DeviceReplacementItem {
		t.Helper()
		run := idgen.New("run-")
		if err := f.st.CreateDeployRun(ctx, store.PatchJobRun{ID: run, TargetDesc: "test", TriggeredBy: "test"}, nil, false); err != nil {
			t.Fatal(err)
		}
		job, err := f.s.planDeploy(ctx, *pkg, *rev, store.AgentRecord{AgentID: agent, OS: "linux", Arch: "amd64"}, deployRequest{Operation: "install"})
		if err != nil {
			t.Fatal(err)
		}
		job.RunID = run
		if err := f.s.persistDeployJob(ctx, job, pkg.Name, "test"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.exec(`DELETE FROM deploy_jobs WHERE run_id = $1`, run) })
		f.exec(`UPDATE agent_actions SET started_at = now() - interval '9 hours' WHERE id = $1`, job.ID)
		return store.DeviceReplacementItem{PackageID: pkgID, RunID: run, Status: replPending}
	}
	status := func(agent string, it store.DeviceReplacementItem) (string, bool) {
		t.Helper()
		f.s.invalidateWindowGate()
		job := &store.DeviceReplacement{ID: "repl", NewAgentID: agent, CreatedAt: time.Now().Add(-9 * time.Hour), Items: []store.DeviceReplacementItem{it}}
		done, err := f.s.refreshReplacement(ctx, job)
		if err != nil {
			t.Fatal(err)
		}
		return job.Items[0].Status, done
	}
	// window covers agent from start for the given time, every day.
	window := func(agent string, start time.Time, long time.Duration) {
		t.Helper()
		id := idgen.New("mw-")
		if err := f.st.UpsertMaintenanceWindow(ctx, store.MaintenanceWindow{ID: id, Name: id, Enabled: true, GroupIDs: []string{staticGroup(t, f.st, "window", agent)},
			Weekdays: []int{0, 1, 2, 3, 4, 5, 6}, StartTime: start.UTC().Format("15:04"), DurationMinutes: int(long.Minutes()), Timezone: "UTC", AppliesTo: []string{"deploy"}}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteMaintenanceWindow(ctx, id) })
	}

	closed, opened, open := f.ids[0], f.ids[1], f.ids[2]
	window(closed, time.Now().Add(2*time.Hour), time.Hour)
	window(opened, time.Now().Add(-time.Hour), 2*time.Hour)
	window(open, time.Now().Add(-5*time.Hour), 6*time.Hour)

	if got, done := status(closed, item(closed)); got != replPending || done {
		t.Errorf("window not open yet: %s, done %v", got, done)
	}
	it := item(opened)
	if got, done := status(opened, it); got != replPending || done {
		t.Errorf("window opened an hour ago, not taken yet: %s, done %v", got, done)
	}
	f.exec(`UPDATE agent_actions SET status = 'running' WHERE run_id = $1`, it.RunID)
	f.exec(`UPDATE deploy_jobs SET status = 'running' WHERE run_id = $1`, it.RunID)
	if got, done := status(opened, it); got != replRunning || done {
		t.Errorf("window opened an hour ago, installing: %s, done %v", got, done)
	}
	// Three hours of an open window are over, as without a window.
	if got, done := status(open, item(open)); got != replNoResponse || !done {
		t.Errorf("window open for five hours, never taken: %s, done %v", got, done)
	}
}
