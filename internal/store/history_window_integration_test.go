package store

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// Reading a history on from a time and in steps comes to every row, while
// reading it without one gives the newest. An export used to read the newest
// only, so what a busy interval added beyond the limit was never sent.
func TestHistoryWindow(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	// Far ahead, so that rows of other tests are not in the window.
	start := time.Date(2090, 1, 1, 0, 0, 0, 0, time.UTC)
	mark := idgen.New("hw-")
	t.Cleanup(func() {
		for _, table := range []string{"patch_job_runs", "playbook_runs", "question_history"} {
			_, _ = s.pool.Exec(context.Background(), `DELETE FROM `+table+` WHERE id LIKE $1`, mark+"%")
		}
	})
	for _, q := range []string{
		`INSERT INTO patch_job_runs (id, schedule_name, target_desc, agent_count, triggered_by, started_at)
		 SELECT $1::text || n, 'x', 'x', 1, 'x', $2::timestamptz + n * interval '1 hour' FROM generate_series(0, 6) n`,
		`INSERT INTO playbook_runs (id, name, steps, target_desc, agent_count, status, triggered_by, started_at)
		 SELECT $1::text || n, 'x', '[]', 'x', 1, 'completed', 'x', $2::timestamptz + n * interval '1 hour' FROM generate_series(0, 6) n`,
		`INSERT INTO question_history (id, text, asked_at)
		 SELECT $1::text || n, 'x', $2::timestamptz + n * interval '1 hour' FROM generate_series(0, 6) n`,
	} {
		if _, err := s.pool.Exec(ctx, q, mark, start); err != nil {
			t.Fatal(err)
		}
	}
	reads := map[string]func(since time.Time) []string{
		"deployments": func(since time.Time) (ids []string) {
			rows, err := s.ListPatchJobRunsSince(ctx, since, 3)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				ids = append(ids, r.ID)
			}
			return ids
		},
		"playbooks": func(since time.Time) (ids []string) {
			rows, err := s.ListPlaybookRunsSince(ctx, since, 3)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				ids = append(ids, r.ID)
			}
			return ids
		},
		"queries": func(since time.Time) (ids []string) {
			rows, err := s.ListQuestionHistorySince(ctx, since, 3)
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				ids = append(ids, r.ID)
			}
			return ids
		},
	}
	for name, read := range reads {
		for _, c := range []struct {
			since time.Time
			want  [3]string
		}{
			{time.Time{}, [3]string{"6", "5", "4"}},
			{start, [3]string{"2", "1", "0"}},
			{start.Add(2 * time.Hour), [3]string{"4", "3", "2"}},
		} {
			got := read(c.since)
			if len(got) != 3 || got[0] != mark+c.want[0] || got[1] != mark+c.want[1] || got[2] != mark+c.want[2] {
				t.Errorf("%s since %v: %v, want %v", name, c.since, got, c.want)
			}
		}
	}
}
