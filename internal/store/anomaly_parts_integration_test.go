package store

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/anomaly"
)

// The part SQL splits the day on the endpoint's clock, computes what
// anomaly.Compute does and decides what anomaly.Metric.Fits does.
func TestAnomalyPartsMatchReference(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	utc, west := testAgent(t, s), testAgent(t, s)
	metric, _ := anomaly.Lookup("cpu")
	const behind = -8 * time.Hour
	now := time.Date(2020, 3, 15, 0, 0, 0, 0, time.UTC)
	since := now.Add(-anomaly.BaselineWindow)

	// Fourteen days with a night of its own and, one night a week, a job
	// that keeps the night from fitting its band.
	value := func(at time.Time) float64 {
		switch h := at.Hour(); {
		case h < 6 && at.Weekday() == time.Sunday:
			return 95
		case h < 6:
			return 60 + float64(h%3)
		default:
			return 10 + float64(h%4)
		}
	}
	insert := func(agent string, at time.Time, v float64) {
		t.Helper()
		if _, err := s.pool.Exec(ctx, `INSERT INTO anomaly_hourly (agent_id, metric, hour, median, lo, hi, n) VALUES ($1,'cpu',$2,$3,$3,$3,12)
ON CONFLICT (agent_id, metric, hour) DO UPDATE SET median = $3`, agent, at, v); err != nil {
			t.Fatal(err)
		}
	}
	for at := since; at.Before(now); at = at.Add(time.Hour) {
		insert(utc, at, value(at))
		insert(west, at, value(at.Add(behind)))
	}
	compute := func(at time.Time) {
		t.Helper()
		if err := s.RecomputeAnomalyParts(ctx, since, at, []anomaly.Metric{metric}, map[string]time.Duration{west: behind}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(agent string, offset time.Duration) map[anomaly.Part]AnomalyPart {
		t.Helper()
		hours, err := s.ListAnomalyHours(ctx, agent, "cpu", since)
		if err != nil {
			t.Fatal(err)
		}
		want := map[anomaly.Part][]float64{}
		for _, h := range hours {
			p := anomaly.PartAt(h.Hour, offset)
			want[p] = append(want[p], h.Median)
		}
		rows, err := s.ListAnomalyParts(ctx, agent, false)
		if err != nil {
			t.Fatal(err)
		}
		got := map[anomaly.Part]AnomalyPart{}
		for _, r := range rows {
			got[r.Part] = r
			ref := anomaly.Compute(want[r.Part])
			if math.Abs(r.Median-ref.Median) > 1e-9 || math.Abs(r.MAD-ref.MAD) > 1e-9 || r.Hours != ref.Hours || r.Offset != offset {
				t.Errorf("%v: SQL %+v, reference %+v", r.Part, r, ref)
			}
			if fits := metric.Fits(ref, want[r.Part]); fits != (r.ActiveSince != nil) {
				t.Errorf("%v: in use %v, reference %v", r.Part, r.ActiveSince != nil, fits)
			}
		}
		return got
	}
	compute(now)
	for agent, offset := range map[string]time.Duration{utc: 0, west: behind} {
		got := check(agent, offset)
		if len(got) != anomaly.PartCount || got[anomaly.Night].ActiveSince != nil || got[anomaly.Morning].ActiveSince == nil {
			t.Fatalf("parts of %v: %+v", offset, got)
		}
		if got[anomaly.Night].Median < 60 || got[anomaly.Afternoon].Median > 14 {
			t.Fatalf("the day was split on another clock: %+v", got)
		}
	}
	active, err := s.ListAnomalyParts(ctx, utc, true)
	if err != nil || len(active) != 3 {
		t.Fatalf("parts in use %+v %v", active, err)
	}

	// Once in use, a part stays so through the hours it is there to catch.
	for i := range 5 {
		insert(utc, now.Add(time.Duration(i-12)*time.Hour), 90)
	}
	compute(now.Add(time.Hour))
	rows, _ := s.ListAnomalyParts(ctx, utc, true)
	if len(rows) != 3 || rows[1].Part != anomaly.Afternoon || !rows[1].ActiveSince.Equal(now) {
		t.Errorf("a part was switched off by what it caught: %+v", rows)
	}
	// An endpoint that moved to another zone starts over; a clock change
	// does not count as moving.
	move := func(off time.Duration, at time.Time) {
		t.Helper()
		if err := s.RecomputeAnomalyParts(ctx, since, at, []anomaly.Metric{metric}, map[string]time.Duration{utc: off}); err != nil {
			t.Fatal(err)
		}
	}
	since1 := func() *time.Time {
		rows, _ := s.ListAnomalyParts(ctx, utc, false)
		return rows[2].ActiveSince
	}
	move(time.Hour, now.Add(2*time.Hour))
	if a := since1(); a == nil || !a.Equal(now) {
		t.Errorf("after a clock change: %v", a)
	}
	move(9*time.Hour, now.Add(3*time.Hour))
	if a := since1(); a != nil && a.Equal(now) {
		t.Errorf("after a move: still in use since %v", a)
	}

	// Too little history left: the part goes, and the whole day judges.
	if _, err := s.pool.Exec(ctx, `DELETE FROM anomaly_hourly WHERE agent_id = $1 AND hour < $2`, utc, now.Add(-7*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	compute(now.Add(4 * time.Hour))
	if rows, _ := s.ListAnomalyParts(ctx, utc, false); len(rows) != 0 {
		t.Errorf("parts from seven days of history: %+v", rows)
	}
}
