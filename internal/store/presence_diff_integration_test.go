package store

import (
	"context"
	"fmt"
	"math/rand/v2"
	"reflect"
	"sync"
	"testing"
	"time"
)

// rewritePresence is the rollup's write before it compared: every row, every
// time. What UpsertPresence leaves behind has to be what this does.
func rewritePresence(t *testing.T, s *Store, agentID string, at time.Time, rows []PresenceRow) {
	t.Helper()
	ctx := context.Background()
	for _, r := range rows {
		var used *time.Time
		if !r.LastUsedReported.IsZero() {
			used = &r.LastUsedReported
		}
		if _, err := s.pool.Exec(ctx, `
INSERT INTO software_presence (agent_id, product_key, name, vendor, version, executable, install_date, last_used_reported, first_seen, last_seen)
VALUES ($1, $3, $4, $5, $6, $7, $8, $9, $2, $2)
ON CONFLICT (agent_id, product_key) DO UPDATE SET
  name = EXCLUDED.name, vendor = EXCLUDED.vendor, version = EXCLUDED.version,
  executable = CASE WHEN EXCLUDED.executable <> '' THEN EXCLUDED.executable ELSE software_presence.executable END,
  install_date = CASE WHEN EXCLUDED.install_date <> '' THEN EXCLUDED.install_date ELSE software_presence.install_date END,
  last_used_reported = greatest(EXCLUDED.last_used_reported, software_presence.last_used_reported),
  last_seen = EXCLUDED.last_seen, removed_at = NULL`,
			agentID, at, r.ProductKey, r.Name, r.Vendor, r.Version, r.Executable, r.InstallDate, used); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.pool.Exec(ctx, `UPDATE software_presence SET removed_at = $2 WHERE agent_id = $1 AND removed_at IS NULL AND last_seen < $2`, agentID, at); err != nil {
		t.Fatal(err)
	}
}

// presenceState is an endpoint's rows as text, without last_seen, and each
// row's writing transaction.
func presenceState(t *testing.T, s *Store, agentID string) (state, writtenBy map[string]string) {
	t.Helper()
	rows, err := s.pool.Query(context.Background(), `SELECT product_key, concat_ws('|', name, vendor, version, executable, install_date,
  coalesce(last_used_reported::text, 'never'), first_seen, coalesce(removed_at::text, 'present')), xmin::text
FROM software_presence WHERE agent_id = $1`, agentID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	state, writtenBy = map[string]string{}, map[string]string{}
	for rows.Next() {
		var k, v, x string
		if err := rows.Scan(&k, &v, &x); err != nil {
			t.Fatal(err)
		}
		state[k], writtenBy[k] = v, x
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return state, writtenBy
}

// Over a long random history of installs, removals, upgrades and fields that
// come and go, writing the difference ends each rollup exactly where
// rewriting everything does, and touches only rows that differ.
func TestPresenceDiffEqualsRewrite(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	diffed, rewritten := testAgent(t, s), testAgent(t, s)
	rng := rand.New(rand.NewPCG(139, 1))
	pick := func(v ...string) string { return v[rng.IntN(len(v))] }
	base := time.Now().UTC().Truncate(time.Second).Add(-100 * 15 * time.Minute)
	var rows []PresenceRow
	for round := range 60 {
		at := base.Add(time.Duration(round) * 15 * time.Minute)
		if round%4 != 3 { // every fourth rollup finds nothing new
			rows = nil
			for i := range 12 {
				if rng.IntN(4) == 0 {
					continue
				}
				r := PresenceRow{ProductKey: fmt.Sprintf("p%02d", i), Name: pick("App", "app"), Vendor: pick("", "Example"),
					Version: pick("1.0", "1.0", "2.0"), Executable: pick("", "app", "app2"), InstallDate: pick("", "2026-01-01", "2026-02-01")}
				if rng.IntN(2) == 0 {
					r.LastUsedReported = base.Add(time.Duration(rng.IntN(72))*time.Hour + 123456789) // finer than Postgres keeps
				}
				rows = append(rows, r)
			}
			rng.Shuffle(len(rows), func(i, j int) { rows[i], rows[j] = rows[j], rows[i] })
		}
		if round == 40 {
			rows = nil // everything removed
		}
		before, wroteBefore := presenceState(t, s, diffed)
		if err := s.UpsertPresence(ctx, diffed, at, rows); err != nil {
			t.Fatal(err)
		}
		rewritePresence(t, s, rewritten, at, rows)
		got, wrote := presenceState(t, s, diffed)
		want, _ := presenceState(t, s, rewritten)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("round %d:\n got %v\nwant %v", round, got, want)
		}
		for k := range got {
			if got[k] == before[k] && wrote[k] != wroteBefore[k] {
				t.Errorf("round %d: %s was written though nothing about it changed", round, k)
			}
		}
	}
}

// Rollups of one endpoint that overlap (two servers during an upgrade) and
// list the same products in different orders wait for each other instead of
// deadlocking, and leave a consistent row set.
func TestPresenceConcurrentRollups(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	agent := testAgent(t, s)
	errs := make(chan error, 200)
	var wg sync.WaitGroup
	for w := range 4 {
		wg.Go(func() {
			for i := range 25 {
				var rows []PresenceRow
				for p := range 60 {
					if (p+i+w)%5 != 0 {
						rows = append(rows, PresenceRow{ProductKey: fmt.Sprintf("p%02d", p), Name: "App", Version: fmt.Sprint(w, i)})
					}
				}
				rand.Shuffle(len(rows), func(a, b int) { rows[a], rows[b] = rows[b], rows[a] })
				errs <- s.UpsertPresence(ctx, agent, time.Now(), rows)
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := presenceState(t, s, agent); len(got) != 60 {
		t.Errorf("%d products, want 60", len(got))
	}
}

// Threat briefings match against this list, and an application that was
// uninstalled no longer exposes its endpoint.
func TestSoftwareRowsLeaveOutRemoved(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	agent := testAgent(t, s)
	at := time.Now().UTC()
	if err := s.UpsertPresence(ctx, agent, at, []PresenceRow{{ProductKey: "kept", Name: "Kept"}, {ProductKey: "removed", Name: "Removed"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertPresence(ctx, agent, at.Add(time.Minute), []PresenceRow{{ProductKey: "kept", Name: "Kept"}}); err != nil {
		t.Fatal(err)
	}
	rows, err := s.ListSoftwareRows(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range rows {
		if r.AgentID == agent {
			names = append(names, r.Name)
		}
	}
	if !reflect.DeepEqual(names, []string{"Kept"}) {
		t.Errorf("installed software: %v, want only Kept", names)
	}
}

func TestPresenceOfADeletedEndpointFails(t *testing.T) {
	s := openTestStore(t)
	if err := s.UpsertPresence(context.Background(), "agt-gone", time.Now(), []PresenceRow{{ProductKey: "p", Name: "P"}}); err == nil {
		t.Error("presence was recorded for an endpoint that does not exist")
	}
}

// BenchmarkPresenceUnchanged is one endpoint's rollup when nothing changed,
// the usual case, at 800 products.
func BenchmarkPresenceUnchanged(b *testing.B) {
	s, agent := benchStore(b)
	var rows []PresenceRow
	for i := range 800 {
		rows = append(rows, PresenceRow{ProductKey: fmt.Sprintf("package-%d", i), Name: fmt.Sprintf("package-%d", i), Vendor: "Ubuntu Developers", Version: "1.2.3-4ubuntu5", InstallDate: "2026-01-01"})
	}
	ctx := context.Background()
	if err := s.UpsertPresence(ctx, agent, time.Now(), rows); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for range b.N {
		if err := s.UpsertPresence(ctx, agent, time.Now(), rows); err != nil {
			b.Fatal(err)
		}
	}
}
