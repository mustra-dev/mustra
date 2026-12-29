package server

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/anomaly"
)

// benchAnomalies gives the 5,000 endpoints of benchFleet two weeks of
// hourly medians and six hours of samples for one metric.
func benchAnomalies(b *testing.B) (*Server, time.Time) {
	b.Helper()
	s, conn := benchFleet(b)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Hour)
	for _, q := range []string{
		`TRUNCATE anomaly_hourly, anomaly_samples, anomaly_baselines, anomaly_part_baselines`,
		`INSERT INTO anomaly_hourly (agent_id, metric, hour, median, lo, hi, n)
		 SELECT 'agt-bench-' || i, 'cpu', date_trunc('hour', now()) - make_interval(hours => h), 20 + (i + h) % 7 + CASE WHEN h % 24 < 6 THEN 30 ELSE 0 END, 0, 100, 12
		 FROM generate_series(1, 5000) i, generate_series(1, 336) h`,
		`INSERT INTO anomaly_samples (agent_id, metric, at, value)
		 SELECT 'agt-bench-' || i, 'cpu', date_trunc('hour', now()) - make_interval(mins => 5 * k), 20 + (i + k) % 7
		 FROM generate_series(1, 5000) i, generate_series(0, 72) k`,
		`UPDATE agents SET timezone = CASE WHEN agent_id LIKE '%1' THEN 'America/Los_Angeles' ELSE 'Europe/Berlin' END`,
		`ANALYZE anomaly_hourly`, `ANALYZE anomaly_samples`,
	} {
		if _, err := conn.Exec(ctx, q); err != nil {
			b.Fatal(err)
		}
	}
	return s, now
}

// BenchmarkAnomalyBaselines is the hourly recomputation without and with the
// parts of the day; BenchmarkAnomalyDetect the scoring pass that runs every
// few minutes:
//
//	MUSTRA_BENCH_FLEET_DSN=… go test ./internal/server -run '^$' -bench 'Anomaly' -benchtime 3x
func BenchmarkAnomalyBaselines(b *testing.B) {
	s, now := benchAnomalies(b)
	ctx := context.Background()
	b.Run("whole-day", func(b *testing.B) {
		for b.Loop() {
			if err := s.store.RecomputeAnomalyBaselines(ctx, now.Add(-anomaly.BaselineWindow), now); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("with-parts", func(b *testing.B) { // each at a time when the parts are due
		for i := 0; b.Loop(); i++ {
			if err := s.recomputeAnomalyBaselines(ctx, now.Add(time.Duration(i)*anomalyPartsEvery)); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkAnomalyDetect(b *testing.B) {
	s, now := benchAnomalies(b)
	ctx := context.Background()
	if err := s.store.RecomputeAnomalyBaselines(ctx, now.Add(-anomaly.BaselineWindow), now); err != nil {
		b.Fatal(err)
	}
	pass := func(b *testing.B) {
		for b.Loop() {
			if err := s.detectAnomalies(ctx, now); err != nil {
				b.Fatal(err)
			}
		}
	}
	b.Run("whole-day", pass)
	if err := s.recomputeAnomalyBaselines(ctx, now); err != nil {
		b.Fatal(err)
	}
	b.Run("with-parts", pass)
}
