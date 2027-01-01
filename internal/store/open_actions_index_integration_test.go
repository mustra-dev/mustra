package store

import (
	"strings"
	"testing"
)

// The loops ask every minute for the actions that are still open, a few among
// everything that was ever done.
func TestOpenActionsAreReadFromTheirIndex(t *testing.T) {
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
	for _, q := range []string{
		`SELECT id FROM agent_actions WHERE ` + openPatchJobFilter,
		`SELECT ` + runOpenSince + ` FROM patch_job_runs r`,
	} {
		rows, err := tx.Query(t.Context(), `EXPLAIN `+q)
		if err != nil {
			t.Fatal(err)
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
			t.Fatal(err)
		}
		if !strings.Contains(plan.String(), "idx_agent_actions_open") {
			t.Errorf("%s reads finished actions too:\n%s", q, plan.String())
		}
	}
}
