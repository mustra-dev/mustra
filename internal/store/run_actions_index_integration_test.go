package store

import (
	"strings"
	"testing"
)

// The index on agent_actions.run_id leaves out the empty ones, and a query
// that does not say so reads the whole table for every run it lists.
func TestRunQueriesCanUseTheRunIndex(t *testing.T) {
	s := openTestStore(t)
	tx, err := s.pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(t.Context()) }()
	// What is left to choose is whether the index can be used at all.
	if _, err := tx.Exec(t.Context(), `SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		q    string
		args []any
	}{
		"open since": {`SELECT ` + runOpenSince + ` FROM patch_job_runs r`, nil},
		"finished":   {`SELECT 1 FROM patch_job_runs p WHERE ` + finishedRun, []any{deployFinalStatuses, actionOpenStatuses}},
	} {
		rows, err := tx.Query(t.Context(), `EXPLAIN `+c.q, c.args...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var plan strings.Builder
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			plan.WriteString(line + "\n")
		}
		if err := rows.Err(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if scans, used := strings.Count(plan.String(), " on agent_actions"), strings.Count(plan.String(), "idx_agent_actions_run ")+strings.Count(plan.String(), "idx_agent_actions_open "); scans == 0 || used < scans {
			t.Errorf("%s: %d of %d reads of agent_actions use an index on the run:\n%s", name, used, scans, plan.String())
		}
	}
}
