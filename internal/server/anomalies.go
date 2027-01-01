package server

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/mustra-dev/mustra/internal/anomaly"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// Anomaly detection: each endpoint judged against its own normal, from
// data agents already send (the performance, processes and services
// sensors and the boot time in facts). Nothing new is collected on the
// endpoint and nothing leaves the server. The judging is
// internal/anomaly; this is the loop that feeds it.

const (
	anomalyEvery = 5 * time.Minute
	// anomalyBucket is the sampling resolution. The performance sensor
	// reports every minute; one value per five minutes is plenty for an
	// hourly median and a fifth of the rows.
	anomalyBucket = 5 * time.Minute
	// How far back each pass reads: twice the interval, so a pass that
	// ran late still sees every snapshot.
	anomalyLookback = 2 * anomalyEvery
	// anomalyBaselineEvery: baselines are medians over two weeks, so an
	// hour-old one is as good as a fresh one.
	anomalyBaselineEvery = time.Hour
	// anomalyPartsEvery: a part of the day gains hours once a day, and
	// recomputing the parts reads as much as the whole-day baselines do.
	anomalyPartsEvery = 6*time.Hour - anomalyBaselineEvery/2
	// anomalyChangeWindow is how long before an anomaly a change counts
	// as "shortly before".
	anomalyChangeWindow = 24 * time.Hour
)

// anomalyDetectWindow is how much recent history detection reads per
// endpoint for a metric: enough for the trailing median plus the sustained
// run.
func anomalyDetectWindow(m anomaly.Metric) time.Duration {
	return anomaly.StatWindow + m.Sustain() + time.Hour
}

// anomalyRetention is how long each tier is kept (see schema.sql).
var anomalyRetention = store.AnomalyRetention{
	Samples:             26 * time.Hour,
	Hours:               anomaly.BaselineWindow + 24*time.Hour,
	Boots:               30 * 24 * time.Hour,
	Closed:              90 * 24 * time.Hour,
	ExpiredSuppressions: 30 * 24 * time.Hour,
}

// anomalyLoop samples, rolls up, recomputes baselines hourly, detects and
// prunes, every five minutes until ctx ends.
func (s *Server) anomalyLoop(ctx context.Context) {
	select {
	case <-ctx.Done():
		return
	case <-time.After(2 * time.Minute):
	}
	ticker := time.NewTicker(anomalyEvery)
	defer ticker.Stop()
	var lastBaseline time.Time
	for {
		now := time.Now()
		if err := s.runAnomalyPass(ctx, now, now.Sub(lastBaseline) >= anomalyBaselineEvery); err != nil {
			if ctx.Err() != nil {
				return
			}
			s.logger.Warn("anomaly detection pass failed", "error", err)
		} else if now.Sub(lastBaseline) >= anomalyBaselineEvery {
			lastBaseline = now
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// runAnomalyPass is one pass of the loop. Split out so a test can drive
// it with a clock of its own.
func (s *Server) runAnomalyPass(ctx context.Context, now time.Time, baselines bool) error {
	if err := s.sampleAnomalyMetrics(ctx, now); err != nil {
		return err
	}
	if err := s.store.RollUpAnomalyHours(ctx, now.Add(-3*time.Hour), now); err != nil {
		return err
	}
	if baselines {
		if err := s.recomputeAnomalyBaselines(ctx, now); err != nil {
			return err
		}
	}
	if err := s.detectAnomalies(ctx, now); err != nil {
		return err
	}
	if err := s.trackAnomalyPatterns(ctx, now); err != nil {
		return err
	}
	return s.store.PruneAnomalyData(ctx, now, anomalyRetention)
}

// sampleAnomalyMetrics stores the values every snapshot collected since
// the last pass carries.
func (s *Server) sampleAnomalyMetrics(ctx context.Context, now time.Time) error {
	since := now.Add(-anomalyLookback)
	perf, err := s.store.RecentSummaries(ctx, string(proto.SensorPerformance), since)
	if err != nil {
		return err
	}
	var samples []store.AnomalySample
	for _, p := range perf {
		var v struct {
			CPU     *float64 `json:"cpu_current"`
			Memory  *float64 `json:"memory_current"`
			Disk    *float64 `json:"disk_current"`
			Samples int      `json:"samples"`
		}
		// One endpoint's malformed summary costs it this sample, nothing
		// more.
		if json.Unmarshal(p.Data, &v) != nil || v.Samples == 0 || p.CollectedAt.After(now.Add(5*time.Minute)) {
			continue
		}
		at := p.CollectedAt.Truncate(anomalyBucket)
		for key, val := range map[string]*float64{"cpu": v.CPU, "memory": v.Memory, "disk": v.Disk} {
			m, _ := anomaly.Lookup(key)
			if val == nil {
				continue
			}
			if clean, ok := m.Clean(*val); ok {
				samples = append(samples, store.AnomalySample{AgentID: p.AgentID, Metric: key, At: at, Value: clean})
			}
		}
	}
	stability, err := s.store.RecentSummaries(ctx, string(proto.SensorStability), since)
	if err != nil {
		return err
	}
	for _, p := range stability {
		if !p.CollectedAt.After(now.Add(5 * time.Minute)) {
			samples = append(samples, stabilitySamples(p)...)
		}
	}
	if err := s.store.InsertAnomalySamples(ctx, samples); err != nil {
		return err
	}
	if err := s.store.SampleInventoryMetrics(ctx, since, anomalyBucket); err != nil {
		return err
	}
	return s.store.SampleReboots(ctx, now.Truncate(anomalyBucket))
}

// stabilitySamples reads the crash and restart counts out of a snapshot. A
// count that was not available, or that does not cover the whole 24 hours
// yet, is no sample: as a low number it would teach the endpoint a normal
// it does not have.
func stabilitySamples(p store.SensorSummary) []store.AnomalySample {
	var v proto.StabilityInfo
	if json.Unmarshal(p.Data, &v) != nil {
		return nil
	}
	var out []store.AnomalySample
	add := func(key string, n *int, hours int) {
		if n == nil || hours < 24 {
			return
		}
		if m, ok := anomaly.Lookup(key); ok {
			if clean, ok := m.Clean(float64(*n)); ok {
				out = append(out, store.AnomalySample{AgentID: p.AgentID, Metric: key, At: p.CollectedAt.Truncate(anomalyBucket), Value: clean})
			}
		}
	}
	add("crashes", v.Crashes, v.CrashesHours)
	add("service_restarts", v.ServiceRestarts, v.RestartsHours)
	return out
}

// recomputeAnomalyBaselines refreshes the whole-day baselines and, every few
// hours, the parts of the day, on each endpoint's own clock.
func (s *Server) recomputeAnomalyBaselines(ctx context.Context, now time.Time) error {
	since := now.Add(-anomaly.BaselineWindow)
	if err := s.store.RecomputeAnomalyBaselines(ctx, since, now); err != nil {
		return err
	}
	if last, err := s.store.AnomalyPartsComputedAt(ctx); err != nil {
		return err
	} else if last != nil && !now.Before(*last) && now.Sub(*last) < anomalyPartsEvery {
		return nil
	}
	metrics, err := s.anomalyMetrics(ctx)
	if err != nil {
		return err
	}
	zones, err := s.store.AgentZones(ctx)
	if err != nil {
		return err
	}
	offsets := make(map[string]time.Duration, len(zones))
	for id, z := range zones {
		if off := agentUTCOffset(z, now); off != 0 {
			offsets[id] = off
		}
	}
	judged := make([]anomaly.Metric, 0, len(metrics))
	for _, m := range metrics {
		judged = append(judged, m)
	}
	return s.store.RecomputeAnomalyParts(ctx, since, now, judged, offsets)
}

// agentUTCOffset is how far an endpoint's clock is from UTC at t: its named
// zone, else the offset it reported, else UTC. Two weeks of history are
// split by today's offset, so for two weeks after a clock change the older
// hours sit one hour off, well inside a six-hour part.
func agentUTCOffset(z store.AgentZone, t time.Time) time.Duration {
	if z.Timezone != "" {
		if loc, err := time.LoadLocation(z.Timezone); err == nil {
			_, off := t.In(loc).Zone()
			return time.Duration(off) * time.Second
		}
	}
	if z.UTCOffsetSeconds != nil && *z.UTCOffsetSeconds > -24*3600 && *z.UTCOffsetSeconds < 24*3600 {
		return time.Duration(*z.UTCOffsetSeconds) * time.Second
	}
	return 0
}

type anomalyKey struct{ agent, metric string }

// anomalyProfiles is what every endpoint, or one, is judged against.
func (s *Server) anomalyProfiles(ctx context.Context, agentID string) (map[anomalyKey]anomaly.Profile, error) {
	baselines, err := s.store.ListAnomalyBaselines(ctx, agentID)
	if err != nil {
		return nil, err
	}
	parts, err := s.store.ListAnomalyParts(ctx, agentID, true)
	if err != nil {
		return nil, err
	}
	out := make(map[anomalyKey]anomaly.Profile, len(baselines))
	for _, b := range baselines {
		out[anomalyKey{b.AgentID, b.Metric}] = anomaly.Profile{Day: anomaly.Baseline{Median: b.Median, MAD: b.MAD, Hours: b.Hours}}
	}
	for _, p := range parts {
		k := anomalyKey{p.AgentID, p.Metric}
		pr, ok := out[k]
		if !ok {
			continue
		}
		if pr.Parts == nil {
			pr.Parts = map[anomaly.Part]anomaly.Baseline{}
		}
		pr.Parts[p.Part] = anomaly.Baseline{Median: p.Median, MAD: p.MAD, Hours: p.Hours}
		pr.Offset = p.Offset
		out[k] = pr
	}
	return out, nil
}

// detectAnomalies judges every endpoint and metric with recent samples or
// an open anomaly, and records what changed.
func (s *Server) detectAnomalies(ctx context.Context, now time.Time) error {
	base, err := s.anomalyProfiles(ctx, "")
	if err != nil {
		return err
	}
	metrics, err := s.anomalyMetrics(ctx)
	if err != nil {
		return err
	}
	window := anomalyDetectWindow(anomaly.Metric{})
	rows, err := s.store.ListAnomalySamples(ctx, now.Add(-window), "", "")
	if err != nil {
		return err
	}
	for _, m := range metrics {
		// Only a metric tuned to a longer run needs older samples.
		if w := anomalyDetectWindow(m); w > window {
			older, err := s.store.ListAnomalySamples(ctx, now.Add(-w), "", m.Key)
			if err != nil {
				return err
			}
			rows = slices.DeleteFunc(rows, func(r store.AnomalySample) bool { return r.Metric == m.Key })
			rows = append(rows, older...)
		}
	}
	series := map[anomalyKey][]anomaly.Sample{}
	for _, r := range rows {
		k := anomalyKey{r.AgentID, r.Metric}
		series[k] = append(series[k], anomaly.Sample{At: r.At, Value: r.Value})
	}
	open, err := s.store.ListAnomalies(ctx, store.AnomalyFilter{State: "open", Whole: true})
	if err != nil {
		return err
	}
	opened := map[anomalyKey]store.Anomaly{}
	for _, a := range open {
		opened[anomalyKey{a.AgentID, a.Metric}] = a
	}
	keys := map[anomalyKey]bool{}
	for k := range series {
		keys[k] = true
	}
	for k := range opened {
		keys[k] = true
	}
	for k := range keys {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		m, ok := metrics[k.metric]
		if !ok {
			continue
		}
		var st *anomaly.Open
		cur, isOpen := opened[k]
		if isOpen {
			st = &anomaly.Open{Direction: cur.Direction, StartedAt: cur.StartedAt, PeakValue: cur.PeakValue, PeakZ: cur.PeakZ}
		}
		b := base[k]
		if isOpen && !b.Day.Ready() {
			// Judge an open anomaly against the baseline it opened on if
			// the stored one has gone (pruned with the endpoint's hours).
			b = anomaly.Profile{Day: anomaly.Baseline{Median: cur.BaselineMedian, MAD: cur.BaselineMAD, Hours: anomaly.MinBaselineHours}}
		}
		d := anomaly.Evaluate(m, b, series[k], st, now)
		switch d.Action {
		case anomaly.Start:
			// Detection reads only the last few hours, which is enough to
			// decide but not to say when a long run began. Opening is
			// rare, so read the endpoint's whole retained day for that.
			if day, err := s.store.ListAnomalySamples(ctx, now.Add(-anomalyRetention.Samples), k.agent, k.metric); err == nil {
				var full []anomaly.Sample
				for _, r := range day {
					full = append(full, anomaly.Sample{At: r.At, Value: r.Value})
				}
				if again := anomaly.Evaluate(m, b, full, nil, now); again.Action == anomaly.Start && again.Direction == d.Direction {
					d = again
				}
			}
			level, score := anomaly.Severity(d.PeakZ, now.Sub(d.At))
			change, changeAt, err := s.store.RecentChange(ctx, k.agent, d.At.Add(-anomalyChangeWindow), d.At)
			if err != nil {
				s.logger.Warn("anomaly change lookup failed", "agent", k.agent, "error", err)
			}
			if _, err := s.store.OpenAnomaly(ctx, store.Anomaly{
				ID: newID("anom-"), AgentID: k.agent, Metric: k.metric, Direction: d.Direction,
				StartedAt: d.At, LastSeenAt: now, BaselineMedian: d.Baseline.Median, BaselineMAD: d.Baseline.MAD, BaselinePart: d.Part.String(),
				Value: d.Value, PeakValue: d.PeakValue, PeakZ: d.PeakZ, Severity: level, Score: score,
				Change: change, ChangeAt: changeAt,
			}); err != nil {
				return err
			}
		case anomaly.Update:
			level, score := anomaly.Severity(d.PeakZ, now.Sub(cur.StartedAt))
			if err := s.store.UpdateAnomaly(ctx, cur.ID, now, d.Value, d.PeakValue, d.PeakZ, level, score); err != nil {
				return err
			}
		case anomaly.Close:
			if err := s.store.CloseAnomaly(ctx, cur.ID, d.At, d.NoData); err != nil {
				return err
			}
		}
	}
	return nil
}
