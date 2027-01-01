package server

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// The server stopped while it was sending a patch run. The endpoints it had
// not got to were on record nowhere, and the run read as finished.
func TestAStoppedPatchRunNamesTheEndpointsItDidNotReach(t *testing.T) {
	f := newMCPFixture(t)
	runID := idgen.New("run-")
	var agents []store.AgentRecord
	for range 20 { // more than are sent to at a time
		id := idgen.New("agt-")
		if err := f.st.UpsertOnRegister(f.ctx, id, proto.AgentInfo{Hostname: id, OS: "linux"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteAgent(context.Background(), id) })
		agents = append(agents, store.AgentRecord{AgentID: id, Hostname: id, OS: "linux"})
	}
	if err := f.st.RecordPatchJobRun(f.ctx, store.PatchJobRun{ID: runID, TargetDesc: "test", AgentCount: len(agents), TriggeredBy: "t"}); err != nil {
		t.Fatal(err)
	}
	mdmTestExec(t, `UPDATE agent_actions SET status = 'cancelled', finished_at = now() WHERE status = 'pending' AND kind = 'patch_apply'`)

	// Nothing can be sent while somebody holds the lock of each endpoint.
	conn, err := pgx.Connect(f.ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	for _, a := range agents {
		if _, err := conn.Exec(f.ctx, `SELECT pg_advisory_lock(hashtext($1))`, "patch-job:"+a.AgentID); err != nil {
			t.Fatal(err)
		}
	}
	ctx, stop := context.WithCancel(f.ctx)
	defer stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.s.deployPatchesToAgents(ctx, agents, "t", runID, true, patchRestart{}, nil)
	}()
	counts := func() map[string]int {
		t.Helper()
		// Not from the store, whose connections all wait for the locks.
		rows, err := conn.Query(f.ctx, `SELECT status, count(*) FROM agent_actions WHERE run_id = $1 GROUP BY status`, runID)
		if err != nil {
			t.Fatal(err)
		}
		c := map[string]int{}
		var status string
		var n int
		if _, err := pgx.ForEachRow(rows, []any{&status, &n}, func() error { c[status] = n; return nil }); err != nil {
			t.Fatal(err)
		}
		return c
	}
	for end := time.Now().Add(5 * time.Second); counts()["pending"] < len(agents) && time.Now().Before(end); {
		time.Sleep(20 * time.Millisecond)
	}
	if got := counts(); got["pending"] != len(agents) {
		t.Errorf("before anything is sent: %v, want all %d pending", got, len(agents))
	}
	stop()
	<-done

	if _, err := f.st.CloseLostPatchQueue(f.ctx, "not sent"); err != nil {
		t.Fatal(err)
	}
	got := counts()
	if got["no_response"] != len(agents) {
		t.Errorf("after the next start: %v, want all %d without a response", got, len(agents))
	}
	if status := deploymentStatus(store.PatchJobRun{StartedAt: time.Now()}, got); status != "no response" {
		t.Errorf("the run reads %q", status)
	}
}

// Two runs over the same endpoint: the one whose turn comes first patches it.
// Neither is refused because the other waits in its queue.
func TestAQueuedPatchJobDoesNotHoldAnotherUp(t *testing.T) {
	f := newMCPFixture(t)
	job := func() store.AgentAction {
		return store.AgentAction{ID: idgen.New("act-"), RunID: idgen.New("run-"), AgentID: f.agent, Kind: "patch_apply", RequestedBy: "t"}
	}
	first, second := job(), job()
	if err := f.st.QueueAgentActions(f.ctx, []store.AgentAction{first, second}); err != nil {
		t.Fatal(err)
	}
	if busy, err := f.st.ClaimPatchAction(f.ctx, first, "started", ""); err != nil || busy != nil {
		t.Fatalf("first: busy %v, error %v", busy, err)
	}
	if busy, err := f.st.ClaimPatchAction(f.ctx, second, "started", ""); err != nil || busy == nil {
		t.Fatalf("second while the first runs: busy %v, error %v", busy, err)
	}
	f.s.recordPatchRefusal(f.ctx, second, "already patching")
	list, err := f.st.ListAgentActions(f.ctx, f.agent, 10)
	if err != nil || len(list) != 2 {
		t.Fatal(list, err)
	}
	for _, a := range list {
		if want := map[string]string{first.ID: "started", second.ID: "failed"}[a.ID]; a.Status != want {
			t.Errorf("%s is %s, want %s", a.ID, a.Status, want)
		}
	}
}
