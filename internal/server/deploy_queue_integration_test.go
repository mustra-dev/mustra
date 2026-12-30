package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func testConn(t *testing.T) *pgx.Conn {
	t.Helper()
	c, err := pgx.Connect(context.Background(), os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close(context.Background()) })
	return c
}

// queueJob puts a deployment on record as if it had been asked for age ago.
func (f *softwareRolloutFixture) queueJob(agentID, status string, age time.Duration, change func(*proto.DeployJob)) proto.DeployJob {
	f.t.Helper()
	ctx := context.Background()
	at := time.Now().Add(-age).UTC()
	pkg, rev := f.publishedPackage()
	j := proto.DeployJob{ID: idgen.New("act-"), AgentID: agentID, PackageID: pkg, RevisionID: rev, Operation: "install", CreatedAt: at}
	if change != nil {
		change(&j)
	}
	if err := f.st.CreateDeployRun(ctx, store.PatchJobRun{ID: j.ID + "-run", TargetDesc: "test", TriggeredBy: "test"}, []proto.DeployJob{j}, false); err != nil {
		f.t.Fatal(err)
	}
	f.exec(`UPDATE deploy_jobs SET status=$2, created_at=$3, updated_at=$3 WHERE id=$1`, j.ID, status, at)
	f.exec(`UPDATE agent_actions SET started_at=$2 WHERE id=$1`, j.ID, at)
	f.t.Cleanup(func() { f.exec(`DELETE FROM deploy_jobs WHERE id=$1`, j.ID) })
	return j
}

func (f *softwareRolloutFixture) exec(sql string, args ...any) {
	f.t.Helper()
	c, err := pgx.Connect(context.Background(), os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		f.t.Fatal(err)
	}
	defer c.Close(context.Background())
	if _, err := c.Exec(context.Background(), sql, args...); err != nil {
		f.t.Fatal(err)
	}
}

func (f *softwareRolloutFixture) jobStatus(id string) (status, detail string) {
	f.t.Helper()
	j, err := f.st.GetDeployJob(context.Background(), id)
	if err != nil || j == nil {
		f.t.Fatalf("read job: %v", err)
	}
	return j.Status, j.Detail
}

func (f *softwareRolloutFixture) actionStatus(agentID, id string) string {
	f.t.Helper()
	var status string
	if err := testConn(f.t).QueryRow(context.Background(), `SELECT status FROM agent_actions WHERE id=$1 AND agent_id=$2`, id, agentID).Scan(&status); err != nil {
		f.t.Fatal(err)
	}
	return status
}

// dispatch runs the dispatch loop for a few rounds or until done says so.
func (f *softwareRolloutFixture) dispatch(s *Server, done func() bool) {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { defer close(stopped); s.deployDispatchLoop(ctx) }()
	for end := time.Now().Add(12 * time.Second); time.Now().Before(end) && !done(); {
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-stopped
}

func TestOldDeploymentsAreNotCrowdedOutOfTheQueue(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	old := f.queueJob(f.ids[0], "queued", 2*time.Hour, func(j *proto.DeployJob) { j.ExpiresAt = time.Now().Add(-time.Hour) })
	run := idgen.New("run-")
	f.exec(`INSERT INTO deploy_jobs(id,run_id,agent_id,package_id,revision_id,job,status)
		SELECT $1||g, $1, $2, $3, $4, jsonb_build_object('id',$1||g,'run_id',$1::text,'agent_id',$2::text), 'running' FROM generate_series(1,1000) g`, run, f.ids[1], old.PackageID, old.RevisionID)
	t.Cleanup(func() { f.exec(`DELETE FROM deploy_jobs WHERE run_id=$1`, run) })

	status := ""
	f.dispatch(f.server(), func() bool { status, _ = f.jobStatus(old.ID); return status != "queued" })
	if status != "expired" {
		t.Fatalf("the oldest deployment is %s, want expired", status)
	}
}

func TestDeploymentsGoOutInTheOrderTheyWereAskedFor(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	f.broker.deployVersion = 1000
	first := f.queueJob(f.ids[0], "queued", 2*time.Hour, nil)
	second := f.queueJob(f.ids[0], "queued", time.Hour, func(j *proto.DeployJob) { j.Operation = "remove" })
	sent := func() (out []string) {
		f.broker.mu.Lock()
		defer f.broker.mu.Unlock()
		for _, c := range f.broker.sent[f.ids[0]] {
			if c.Cmd == "run_deploy" {
				out = append(out, c.Deploy.ID)
			}
		}
		return out
	}
	s := f.server()
	f.dispatch(s, func() bool { return len(sent()) >= 2 })
	if got := sent(); len(got) < 2 || got[0] != first.ID || got[1] != second.ID {
		t.Fatalf("sent %v, want the install %s and then the removal %s", got, first.ID, second.ID)
	}
}

// An endpoint that does not answer for its first job is not offered the next
// one in the same round: it could come back just then and get that one first.
func TestSilentEndpointIsNotOfferedItsNextDeployment(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	f.broker.mute[f.ids[0]] = true
	f.queueJob(f.ids[0], "queued", 2*time.Hour, nil)
	f.queueJob(f.ids[0], "queued", time.Hour, nil)
	f.server().dispatchDeployJobs(context.Background())
	if n := f.broker.counts()[f.ids[0]]; n != 1 {
		t.Fatalf("a silent endpoint was asked %d times in one round, want once", n)
	}
}

func TestDeploymentEndsWhenItsEndpointIsRemoved(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	j := f.queueJob(f.ids[0], "running", time.Hour, nil)
	kept := f.queueJob(f.ids[1], "running", time.Hour, nil)
	if err := f.st.DeleteAgent(context.Background(), f.ids[0]); err != nil {
		t.Fatal(err)
	}
	status, detail := "", ""
	f.dispatch(f.server(), func() bool { status, detail = f.jobStatus(j.ID); return status != "running" })
	if status != "cancelled" || !strings.Contains(detail, "removed") {
		t.Fatalf("the job of a removed endpoint is %s (%s), want cancelled", status, detail)
	}
	if status, _ := f.jobStatus(kept.ID); status != "running" {
		t.Fatalf("the job of an endpoint that is still there became %s", status)
	}
}

// An agent restart and the daily sweep close what was lost. A deployment that
// has not been sent, or that waits on the endpoint, is not.
func TestOutstandingDeploymentsAreNotClosedEarly(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := context.Background()
	agent := f.ids[0]
	open := map[string]string{}
	for _, status := range []string{"held", "queued", "waiting_user", "waiting_download", "reboot_required"} {
		open[status] = f.queueJob(agent, status, 30*time.Hour, nil).ID
	}
	heard := f.queueJob(agent, "running", 30*time.Hour, nil).ID
	f.exec(`UPDATE deploy_jobs SET updated_at=now() WHERE id=$1`, heard)
	open["running, heard from"] = heard
	lost := f.queueJob(agent, "running", 30*time.Hour, nil).ID

	if _, err := f.st.InterruptAgentActions(ctx, agent, nil); err != nil {
		t.Fatal(err)
	}
	for what, id := range open {
		if got := f.actionStatus(agent, id); got != "started" {
			t.Errorf("after an agent restart, the %s deployment reads %s", what, got)
		}
	}
	if _, err := f.st.SweepAbandonedActions(ctx, 24*time.Hour, "no result"); err != nil {
		t.Fatal(err)
	}
	for what, id := range open {
		if got := f.actionStatus(agent, id); got != "started" {
			t.Errorf("after the sweep, the %s deployment reads %s", what, got)
		}
	}
	if got := f.actionStatus(agent, lost); got != "timed_out" {
		t.Errorf("a deployment nothing was heard of for a day reads %s, want timed_out", got)
	}
}

// One endpoint that cannot take a scheduled deployment does not cost the
// others theirs.
func TestScheduleLeavesOutOnlyTheEndpointThatCannot(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	pkg, _ := f.publishedPackage()
	needs, needsRev := f.publishedPackage()
	f.exec(`UPDATE deploy_revisions SET definition=jsonb_set(definition,'{variants,0,actions,install,dependencies}',
		jsonb_build_array(jsonb_build_object('package_id',$2::text,'revision_id',$3::text))) WHERE package_id=$1`, pkg, needs, needsRev)
	act, rec := f.saveAction(s, f.author, "POST", "", map[string]any{"name": idgen.New("skip-"), "package_id": pkg, "operation": "install",
		"agent_ids": f.ids, "kind": "daily", "time_of_day": "03:00", "enabled": true})
	if rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	t.Cleanup(func() { _ = f.st.DeleteScheduledAction(context.Background(), act.ID) })
	// What the package depends on is to be had for one distribution only.
	restrict := func(distribution string) {
		f.exec(`UPDATE deploy_revisions SET definition=jsonb_set(definition,'{variants,0,distribution}',$2::jsonb) WHERE package_id=$1`, needs, fmt.Sprintf(`[%q]`, distribution))
	}
	restrict("debian")
	f.exec(`UPDATE agents SET platform=CASE WHEN agent_id=$1 THEN 'arch' ELSE 'debian' END WHERE agent_id=ANY($2)`, f.ids[0], f.ids)

	runID, n, err := s.fireScheduledAction(context.Background(), act, "test")
	if err != nil || n != 2 {
		t.Fatalf("fired on %d endpoints (%v), want 2", n, err)
	}
	jobs := f.jobs(runID)
	if _, ok := jobs[f.ids[0]]; ok || len(jobs) != 2 {
		t.Fatalf("the run has %d jobs, the endpoint left out among them: %v", len(jobs), ok)
	}
	var recorded int
	if err := testConn(t).QueryRow(context.Background(), `SELECT count(*) FROM audit_events WHERE action='schedule.endpoints_skipped' AND target=$1`, act.Name).Scan(&recorded); err != nil || recorded != 1 {
		t.Errorf("%d audit records of the endpoint left out (%v), want 1", recorded, err)
	}

	restrict("fedora")
	if runID, _, err := s.fireScheduledAction(context.Background(), act, "test"); err == nil || !strings.Contains(err.Error(), "no configuration") {
		t.Errorf("no endpoint could take it, yet it fired %q: %v", runID, err)
	}
}

// With no room for the deployment log, how a deployment ended is recorded all
// the same.
func TestDeployOutcomeWithoutItsLog(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	notADir := t.TempDir() + "/file"
	if err := os.WriteFile(notADir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MUSTRA_PACKAGE_FILE_DIR", notADir)
	for _, status := range []string{"succeeded", "failed"} {
		j := f.queueJob(f.ids[0], "accepted", time.Minute, nil)
		if err := f.server().consumeDeployEvent(context.Background(), proto.DeployEvent{ID: idgen.New("evt-"), JobID: j.ID, RunID: j.RunID, AgentID: j.AgentID,
			Status: status, Stage: "result", Message: "exit status 7", Timestamp: time.Now()}); err != nil {
			t.Fatal(err)
		}
		if got, detail := f.jobStatus(j.ID); got != status || !strings.Contains(detail, "exit status 7") {
			t.Errorf("job is %q (%s), want %s", got, detail, status)
		}
	}
}

// One endpoint's jobs, and one job by its ID, are found behind any number of
// newer ones.
func TestOldDeployJobsAreFoundByEndpointAndID(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	old := f.queueJob(f.ids[0], "running", 48*time.Hour, nil)
	run := idgen.New("run-")
	f.exec(`INSERT INTO deploy_jobs(id,run_id,agent_id,package_id,revision_id,job,status)
		SELECT $1||g, $1, $2, $3, $4, jsonb_build_object('id',$1||g,'run_id',$1::text,'agent_id',$2::text), 'succeeded' FROM generate_series(1,1000) g`, run, f.ids[1], old.PackageID, old.RevisionID)
	t.Cleanup(func() { f.exec(`DELETE FROM deploy_jobs WHERE run_id=$1`, run) })
	s := f.server()
	admin := &store.User{ID: f.author.ID, Username: f.author.Username, IsAdmin: true}
	for query, want := range map[string]int{"agent_id=" + f.ids[0]: 1, "id=" + old.ID: 1, "id=" + old.ID + "&agent_id=" + f.ids[1]: 0, "run_id=" + run: 1000} {
		rec := serveGated(s, "GET /api/deploy/jobs", "GET", "/api/deploy/jobs?"+query, "", admin, nil)
		var got deployJobsResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(rec.Code, err)
		}
		if len(got.Jobs) != want || want == 1 && got.Jobs[0].ID != old.ID {
			t.Errorf("%s: %d jobs, want %d", query, len(got.Jobs), want)
		}
	}
}
