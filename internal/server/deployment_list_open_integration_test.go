package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// A rollout halted last week was not on the list any more once 200 runs had
// started since, and nobody was asked to resume it.
func TestOpenDeploymentsStayListed(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	pool := testPool(t)
	mark := idgen.New("run-")
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM patch_job_runs WHERE id LIKE $1`, mark+"%")
	})
	halted, waiting, over := mark+"-halted", mark+"-waiting", mark+"-over"
	if _, err := pool.Exec(t.Context(), `INSERT INTO patch_job_runs (id, schedule_name, target_desc, agent_count, triggered_by, started_at)
		SELECT $1 || '-' || i, 'x', '', 1, 'x', now() FROM generate_series(1, $2::int) i
		UNION ALL SELECT id, 'x', '', 1, 'x', now() - interval '20 days' FROM unnest($3::text[]) AS t(id)`,
		mark, deploymentListRuns, []string{halted, waiting, over}); err != nil {
		t.Fatal(err)
	}
	ro, err := st.CreateRingRollout(t.Context(), store.RingRollout{ID: idgen.New("rr-"), Kind: "software", Status: "running",
		Rings: []store.RolloutRing{}, Params: json.RawMessage(`{"run_id":"` + halted + `"}`)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pool.Exec(context.Background(), `DELETE FROM ring_rollouts WHERE id = $1`, ro.ID) })
	if _, err := pool.Exec(t.Context(), `UPDATE ring_rollouts SET status = 'halted' WHERE id = $1`, ro.ID); err != nil {
		t.Fatal(err)
	}
	for run, status := range map[string]string{waiting: "waiting", over: "succeeded"} {
		if _, err := pool.Exec(t.Context(), `INSERT INTO agent_actions (id, run_id, agent_id, kind, summary, status, requested_by, finished_at)
			VALUES ($1,$2,$3,'patch_apply','x',$4,'x', CASE WHEN $4 = 'succeeded' THEN now() END)`, idgen.New("act-"), run, ids[0], status); err != nil {
			t.Fatal(err)
		}
	}
	w := callSave(s.handleListDeployments, "GET", "/api/patches/deployments", "", "")
	var got listDeploymentsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	status := map[string]string{}
	for _, d := range got.Deployments {
		status[d.ID] = d.Status
	}
	if status[halted] != "halted" || status[waiting] == "" {
		t.Errorf("the halted rollout is %q, the waiting run %q", status[halted], status[waiting])
	}
	if _, listed := status[over]; listed {
		t.Error("an old run that is over is listed")
	}
	if got.Total < deploymentListRuns+3 || got.Total <= len(got.Deployments) {
		t.Errorf("%d listed of %d", len(got.Deployments), got.Total)
	}
}
