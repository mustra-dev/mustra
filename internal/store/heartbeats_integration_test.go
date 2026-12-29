package store

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

func benchStore(b *testing.B) (*Store, string) {
	b.Helper()
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		b.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(s.Close)
	id := idgen.New("agt-bench-")
	if err := s.UpsertOnRegister(ctx, id, proto.AgentInfo{Hostname: "bench", OS: "linux"}); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.DeleteAgent(context.Background(), id) })
	return s, id
}

func lastHeartbeat(t *testing.T, s *Store, id string) time.Time {
	t.Helper()
	var at time.Time
	if err := s.pool.QueryRow(context.Background(), `SELECT last_heartbeat FROM agents WHERE agent_id = $1`, id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

func TestRecordHeartbeats(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	a, b, busy := testAgent(t, s), testAgent(t, s), testAgent(t, s)
	now := time.Now().UTC().Truncate(time.Microsecond)

	// a had been retired; hearing from it makes it managed again.
	if _, err := s.pool.Exec(ctx, `UPDATE agents SET managed = false, retired_at = now(), retired_reason = 'offline' WHERE agent_id = $1`, a); err != nil {
		t.Fatal(err)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM agents WHERE agent_id = $1 FOR UPDATE`, busy); err != nil {
		t.Fatal(err)
	}
	wctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	res, err := s.RecordHeartbeats(wctx, map[string]time.Time{a: now, b: now.Add(-time.Second), busy: now, "agt-never": now})
	if err != nil {
		t.Fatalf("an endpoint with a locked row held up the others: %v", err)
	}
	if res.Recorded != 2 || !slices.Equal(res.Unknown, []string{"agt-never"}) || !slices.Equal(res.Busy, []string{busy}) {
		t.Errorf("result %+v", res)
	}
	if got := lastHeartbeat(t, s, a); !got.Equal(now) {
		t.Errorf("a: %v, want %v", got, now)
	}
	if got := lastHeartbeat(t, s, b); !got.Equal(now.Add(-time.Second)) {
		t.Errorf("b: %v", got)
	}
	var managed bool
	var retiredAt *time.Time
	var reason string
	if err := s.pool.QueryRow(ctx, `SELECT managed, retired_at, retired_reason FROM agents WHERE agent_id = $1`, a).Scan(&managed, &retiredAt, &reason); err != nil {
		t.Fatal(err)
	}
	if !managed || retiredAt != nil || reason != "" {
		t.Errorf("still retired: managed %v, at %v, %q", managed, retiredAt, reason)
	}
	if err := s.RecordHeartbeat(ctx, "agt-never", now); !errors.Is(err, ErrUnknownAgent) {
		t.Errorf("unknown agent: %v", err)
	}
}

func TestLateHeartbeatDoesNotMoveBack(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	id := testAgent(t, s)
	now := time.Now().UTC().Truncate(time.Microsecond)
	record := func(at time.Time) time.Time {
		t.Helper()
		if err := s.RecordHeartbeat(ctx, id, at); err != nil {
			t.Fatal(err)
		}
		return lastHeartbeat(t, s, id)
	}
	record(now)
	if got := record(now.Add(-20 * time.Second)); !got.Equal(now) {
		t.Errorf("a late heartbeat moved last_heartbeat to %v", got)
	}
	// An endpoint whose clock was a day ahead, then corrected.
	record(now.Add(24 * time.Hour))
	if got := record(now); !got.Equal(now) {
		t.Errorf("last_heartbeat stayed in the future: %v", got)
	}
}

// The writes a thousand heartbeats take, one at a time and in one batch.
func BenchmarkHeartbeats1000(b *testing.B) {
	s, _ := benchStore(b)
	ctx := context.Background()
	at := map[string]time.Time{}
	if _, err := s.pool.Exec(ctx, `INSERT INTO agents (agent_id, hostname, os, arch, site) SELECT 'agt-hb-' || i, 'hb', 'linux', 'amd64', '' FROM generate_series(1, 1000) i ON CONFLICT DO NOTHING`); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _, _ = s.pool.Exec(context.Background(), `DELETE FROM agents WHERE agent_id LIKE 'agt-hb-%'`) })
	rows, err := s.pool.Query(ctx, `SELECT agent_id FROM agents WHERE agent_id LIKE 'agt-hb-%'`)
	if err != nil {
		b.Fatal(err)
	}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			b.Fatal(err)
		}
		at[id] = time.Now()
	}
	rows.Close()
	b.Run("each", func(b *testing.B) {
		for range b.N {
			for id := range at {
				if err := s.RecordHeartbeat(ctx, id, time.Now()); err != nil {
					b.Fatal(err)
				}
			}
		}
	})
	b.Run("batch", func(b *testing.B) {
		for range b.N {
			if _, err := s.RecordHeartbeats(ctx, at); err != nil {
				b.Fatal(err)
			}
		}
	})
}
