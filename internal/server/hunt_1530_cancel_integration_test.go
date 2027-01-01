package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestCancellingAJobWhoseAnswerWasLost(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	f.broker.deployVersion = proto.DeployVersion
	s := f.server()
	ctx := context.Background()
	pkg, rev := f.published("install")
	queue := func(expires time.Time) string {
		run, job := idgen.New("run-"), idgen.New("act-")
		if err := f.st.CreateDeployRun(ctx, store.PatchJobRun{ID: run, ScheduleName: "test", TriggeredBy: "test"}, []proto.DeployJob{{ID: job, RunID: run, AgentID: f.ids[0],
			PackageID: pkg.ID, RevisionID: rev.ID, Operation: "install", ExpiresAt: expires}}); err != nil {
			t.Fatal(err)
		}
		return job
	}
	dispatch := func(id string) *store.DeployJobRecord {
		t.Helper()
		list, err := f.st.ListDeployJobs(ctx, store.DeployJobFilter{ID: id})
		if err != nil || len(list) != 1 {
			t.Fatal(list, err)
		}
		s.dispatchDeployJob(ctx, list[0], map[string]bool{})
		r, err := f.st.GetDeployJob(ctx, id)
		if err != nil || r == nil {
			t.Fatal(r, err)
		}
		return r
	}
	mute := func(on bool) { f.broker.mu.Lock(); f.broker.mute[f.ids[0]] = on; f.broker.mu.Unlock() }
	// The question about its capabilities is answered, the job itself is not.
	lose := func(id string) {
		f.broker.mu.Lock()
		f.broker.received = func() { mute(true) }
		f.broker.mu.Unlock()
		dispatch(id)
		f.broker.mu.Lock()
		f.broker.received = nil
		f.broker.mu.Unlock()
	}

	never := queue(time.Time{})
	if err := f.st.CancelDeployJob(ctx, never, false); err != nil {
		t.Fatal(err)
	}
	if r := dispatch(never); r.Status != "cancelled" || r.Detail != "Cancelled before dispatch" {
		t.Errorf("a job that was never sent ends as %s (%s)", r.Status, r.Detail)
	}

	sent := queue(time.Time{})
	lose(sent)
	if err := f.st.CancelDeployJob(ctx, sent, false); err != nil {
		t.Fatal(err)
	}
	if r := dispatch(sent); r.Status != "queued" {
		t.Errorf("a job the endpoint may be running ends as %s (%s) before the endpoint answered", r.Status, r.Detail)
	}
	mute(false)
	dispatch(sent)
	f.broker.mu.Lock()
	cmds := f.broker.sent[f.ids[0]]
	last := cmds[len(cmds)-1]
	f.broker.mu.Unlock()
	if last.Cmd != "cancel_deploy" || last.ActionID != sent {
		t.Errorf("the endpoint was last sent %q, want the cancellation", last.Cmd)
	}

	late := queue(time.Now().Add(5 * time.Second))
	lose(late)
	mute(false)
	f.exec(`UPDATE deploy_jobs SET job = jsonb_set(job, '{expires_at}', to_jsonb(now() - interval '1 second')) WHERE id=$1`, late)
	if r := dispatch(late); r.Status != "expired" || !strings.Contains(r.Detail, "may have run it") {
		t.Errorf("a job sent before it expired ends as %s (%s)", r.Status, r.Detail)
	}
}
