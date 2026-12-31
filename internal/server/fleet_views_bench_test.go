package server

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/store"
)

var benchSeeded = os.Getenv("MUSTRA_BENCH_KEEP") != ""

// benchFleet is a store holding 5,000 synthetic endpoints with 24 pending
// patches each. It truncates the agents table, so it needs a database of its
// own: MUSTRA_BENCH_FLEET_DSN, never the one the tests use. With
// MUSTRA_BENCH_KEEP set it measures what an earlier run left there.
func benchFleet(b *testing.B) (*Server, *pgx.Conn) {
	b.Helper()
	dsn := os.Getenv("MUSTRA_BENCH_FLEET_DSN")
	if dsn == "" {
		b.Skip("set MUSTRA_BENCH_FLEET_DSN to a disposable Postgres database of its own")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(st.Close)
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = conn.Close(context.Background()) })
	seed := []string{
		`TRUNCATE agents CASCADE`,
		`TRUNCATE patch_observations`,
		`INSERT INTO agents (agent_id, hostname, os, arch, site, agent_version, platform, platform_version, last_heartbeat)
		 SELECT 'agt-bench-' || i, 'host-' || lpad(i::text, 5, '0'), 'linux', 'amd64', 'site-' || i % 9, '1.8.0', 'ubuntu', '24.04', now()
		 FROM generate_series(1, 5000) i`,
		`INSERT INTO agent_sensor_data (agent_id, sensor, collected_at, data)
		 SELECT 'agt-bench-' || i, 'patches', now(), (SELECT jsonb_agg(jsonb_build_object('name', 'package-' || (i + j * 7) % 400,
		   'current_version', '1.2.3-4ubuntu5', 'new_version', '1.2.3-4ubuntu6', 'severity', CASE WHEN j % 3 = 0 THEN 'security' ELSE '' END))
		   FROM generate_series(1, 24) j) FROM generate_series(1, 5000) i`,
		`INSERT INTO agent_sensor_data (agent_id, sensor, collected_at, data)
		 SELECT 'agt-bench-' || i, 'patch_status', now(), '{"ok": true, "checked_at": "2026-01-01T00:00:00Z"}' FROM generate_series(1, 5000) i`,
		`INSERT INTO patch_observations (os, name, new_version, first_seen, last_seen)
		 SELECT 'linux', 'package-' || i, '1.2.3-4ubuntu6', now() - interval '9 days', now() FROM generate_series(0, 399) i`,
		`ANALYZE`,
	}
	if benchSeeded {
		seed = nil
	}
	benchSeeded = true
	for _, q := range seed {
		if _, err := conn.Exec(ctx, q); err != nil {
			b.Fatal(err)
		}
	}
	s := &Server{logger: slog.Default(), store: st, live: &liveConfig{}, syslog: &syslogSink{}}
	s.live.setAgent(time.Hour, 0, "")
	b.ReportAllocs()
	return s, conn
}

// benchViewers has four viewers load a view over and over while the fleet
// keeps reporting: one endpoint's snapshot is replaced before each load,
// about what 5,000 endpoints on the default interval do in a fifth of a
// second.
func benchViewers(b *testing.B, conn *pgx.Conn, load func()) {
	b.Helper()
	const viewers = 4
	var mu sync.Mutex
	var took []time.Duration
	n := 0
	b.ResetTimer()
	var wg sync.WaitGroup
	for range viewers {
		wg.Go(func() {
			for {
				mu.Lock()
				if n >= b.N {
					mu.Unlock()
					return
				}
				n++
				_, err := conn.Exec(context.Background(), `UPDATE agent_sensor_data SET collected_at = now() WHERE sensor = 'patches' AND agent_id = 'agt-bench-' || $1::int`, n%5000+1)
				mu.Unlock()
				if err != nil {
					b.Error(err)
					return
				}
				start := time.Now()
				load()
				d := time.Since(start)
				mu.Lock()
				took = append(took, d)
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	b.StopTimer()
	slices.Sort(took)
	b.ReportMetric(float64(took[len(took)/2].Microseconds())/1000, "p50-ms")
	b.ReportMetric(float64(took[len(took)*95/100].Microseconds())/1000, "p95-ms")
}

// BenchmarkPatchesSummary and BenchmarkSecurityPosture measure the two views
// that read every endpoint's pending patches:
//
//	MUSTRA_BENCH_FLEET_DSN=… go test ./internal/server -run '^$' -bench 'PatchesSummary|SecurityPosture' -benchtime 60x
func BenchmarkPatchesSummary(b *testing.B) {
	s, conn := benchFleet(b)
	benchViewers(b, conn, func() {
		w := httptest.NewRecorder()
		s.handlePatchesSummary(w, httptest.NewRequest(http.MethodGet, "/api/patches", nil))
		if w.Code != http.StatusOK || w.Body.Len() < 1<<20 {
			b.Errorf("status %d, %d bytes", w.Code, w.Body.Len())
		}
	})
}

func BenchmarkSecurityPosture(b *testing.B) {
	s, conn := benchFleet(b)
	panels := []dashboardPanel{
		{reportSection: reportSection{Title: "Missing patches", Source: "patches"}, Chart: "number"},
		{reportSection: reportSection{Title: "Patches by severity", Source: "patches", GroupBy: "severity"}, Chart: "donut"},
		{reportSection: reportSection{Title: "Most-missed patches", Source: "patches", Columns: []string{"hostname", "patch", "severity"}, Limit: 15}, Chart: "table"},
	}
	benchViewers(b, conn, func() {
		ctx := withExportMemo(context.Background())
		for _, p := range panels {
			if d := s.evaluatePanel(ctx, "db-bench", p, nil, 0); d.Count != 5000*24 {
				b.Errorf("%s: %d rows (%s)", p.Title, d.Count, d.Error)
			}
		}
	})
}
