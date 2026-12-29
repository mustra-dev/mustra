package store

import (
	"context"
	"fmt"
	"time"

	"github.com/mustra-dev/mustra/internal/anomaly"
)

// AnomalyPart is one endpoint's baseline for a quarter of its own day.
type AnomalyPart struct {
	AgentID string
	Metric  string
	Part    anomaly.Part
	Median  float64
	MAD     float64
	Hours   int
	Offset  time.Duration
	// ActiveSince is nil until the part is used.
	ActiveSince *time.Time
}

// RecomputeAnomalyParts recomputes the baselines of the parts of the day
// from the hourly medians since since. offsets is each endpoint's distance
// from UTC; one left out is at UTC.
//
// A part starts being used when its own hours fit its band
// (anomaly.Metric.Fits), and stays in use after that, so the deviation it
// exists to catch does not switch it off. An endpoint that moved to another
// time zone starts over, since its hours now fall in other parts. A part
// without enough hours has no row, and the whole-day band judges it.
func (s *Store) RecomputeAnomalyParts(ctx context.Context, since, now time.Time, metrics []anomaly.Metric, offsets map[string]time.Duration) error {
	ids, secs := make([]string, 0, len(offsets)), make([]int32, 0, len(offsets))
	for id, off := range offsets {
		ids, secs = append(ids, id), append(secs, int32(off/time.Second))
	}
	keys := make([]string, len(metrics))
	floor, floorRel, k := make([]float64, len(metrics)), make([]float64, len(metrics)), make([]float64, len(metrics))
	high, low := make([]bool, len(metrics)), make([]bool, len(metrics))
	for i, m := range metrics {
		keys[i], floor[i], floorRel[i], k[i], high[i], low[i] = m.Key, m.Floor, m.FloorRel, m.K(), m.High, m.Low
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("recompute anomaly parts: %w", err)
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `
WITH z AS (
  SELECT * FROM unnest($3::text[], $4::int[]) AS t(agent_id, secs)
), h AS MATERIALIZED (
  SELECT a.agent_id, a.metric, coalesce(z.secs, 0) AS secs, a.median AS v,
         (extract(hour FROM a.hour AT TIME ZONE 'UTC' + make_interval(secs => coalesce(z.secs, 0)))::int / $5::int) AS part
  FROM anomaly_hourly a LEFT JOIN z ON z.agent_id = a.agent_id
  WHERE a.hour >= $1
), m AS (
  SELECT agent_id, metric, secs, part, percentile_cont(0.5) WITHIN GROUP (ORDER BY v) AS med, count(*) AS n
  FROM h GROUP BY 1, 2, 3, 4 HAVING count(*) >= $6
), d AS (
  SELECT m.agent_id, m.metric, m.secs, m.part, m.med, m.n, array_agg(h.v) AS vs,
         percentile_cont(0.5) WITHIN GROUP (ORDER BY abs(h.v - m.med)) AS mad
  FROM m JOIN h USING (agent_id, metric, part)
  GROUP BY 1, 2, 3, 4, 5, 6
), k AS (
  SELECT * FROM unnest($7::text[], $8::float8[], $9::float8[], $10::float8[], $11::bool[], $12::bool[])
    AS t(metric, floor, floor_rel, k, high, low)
), f AS (
  SELECT d.*, (SELECT count(*) FROM unnest(d.vs) v
               WHERE (k.high AND v > d.med + b.half) OR (k.low AND v < d.med - b.half)) <= $13 AS fits
  FROM d JOIN k USING (metric)
  CROSS JOIN LATERAL (SELECT k.k * greatest($14 * d.mad, greatest(k.floor, k.floor_rel * abs(d.med)) / $15, 1e-9) AS half) b
)
INSERT INTO anomaly_part_baselines AS p (agent_id, metric, part, median, mad, hours, utc_offset, active_since, computed_at)
SELECT agent_id, metric, part, med, mad, n, secs, CASE WHEN fits THEN $2::timestamptz END, $2 FROM f
ON CONFLICT (agent_id, metric, part) DO UPDATE SET
  median = EXCLUDED.median, mad = EXCLUDED.mad, hours = EXCLUDED.hours, utc_offset = EXCLUDED.utc_offset,
  -- An hour's difference is a clock change, not a move.
  active_since = CASE WHEN abs(p.utc_offset - EXCLUDED.utc_offset) <= 3600 THEN coalesce(p.active_since, EXCLUDED.active_since)
                      ELSE EXCLUDED.active_since END,
  computed_at = EXCLUDED.computed_at`,
		since, now, ids, secs, anomaly.PartHours, anomaly.MinPartHours, keys, floor, floorRel, k, high, low,
		anomaly.PartSlack, anomaly.MADScale, anomaly.KOpen)
	if err != nil {
		return fmt.Errorf("recompute anomaly parts: %w", err)
	}
	// What was not written just now has too little history left.
	if _, err := tx.Exec(ctx, `DELETE FROM anomaly_part_baselines WHERE computed_at < $1`, now); err != nil {
		return fmt.Errorf("drop stale anomaly parts: %w", err)
	}
	return tx.Commit(ctx)
}

// AnomalyPartsComputedAt is when the parts were last computed, or nil.
func (s *Store) AnomalyPartsComputedAt(ctx context.Context) (at *time.Time, err error) {
	if err := s.pool.QueryRow(ctx, `SELECT max(computed_at) FROM anomaly_part_baselines`).Scan(&at); err != nil {
		return nil, fmt.Errorf("read anomaly parts: %w", err)
	}
	return at, nil
}

// ListAnomalyParts returns the part baselines of every endpoint, or one:
// all of them, or only those in use.
func (s *Store) ListAnomalyParts(ctx context.Context, agentID string, activeOnly bool) ([]AnomalyPart, error) {
	rows, err := s.pool.Query(ctx, `
SELECT agent_id, metric, part, median, mad, hours, utc_offset, active_since FROM anomaly_part_baselines
WHERE ($1 = '' OR agent_id = $1) AND (NOT $2 OR active_since IS NOT NULL)
ORDER BY agent_id, metric, part`, agentID, activeOnly)
	if err != nil {
		return nil, fmt.Errorf("list anomaly parts: %w", err)
	}
	defer rows.Close()
	var out []AnomalyPart
	for rows.Next() {
		var p AnomalyPart
		var part, secs int
		if err := rows.Scan(&p.AgentID, &p.Metric, &part, &p.Median, &p.MAD, &p.Hours, &secs, &p.ActiveSince); err != nil {
			return nil, fmt.Errorf("scan anomaly part: %w", err)
		}
		p.Part, p.Offset = anomaly.Part(part), time.Duration(secs)*time.Second
		out = append(out, p)
	}
	return out, rows.Err()
}
