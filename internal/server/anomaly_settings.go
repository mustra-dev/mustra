package server

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"time"

	"github.com/mustra-dev/mustra/internal/anomaly"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

// Per-metric anomaly tuning. Stored sparsely, as one setting: a metric left
// at its defaults is not in it, so it follows them if they ever change.

const settingAnomalyTuning = "anomalies.tuning"

// anomalyMetricTuning is one metric's tuning.
type anomalyMetricTuning struct {
	// Metric is a metric key from GET /api/anomalies.
	Metric string `json:"metric" api:"required"`
	// BandWidth is how many robust standard deviations either side of an
	// endpoint's own median are normal, 2 to 12; the default is 4. 0 or left
	// out is the default.
	BandWidth float64 `json:"band_width"`
	// SustainMinutes is how long a value must stay outside the band before
	// an anomaly opens, 30 to 720; the default is 120. 0 or left out is the
	// default.
	SustainMinutes int `json:"sustain_minutes"`
}

// anomalySettingsRequest is the body of PUT /api/anomalies/settings.
type anomalySettingsRequest struct {
	// Metrics replaces the whole tuning: a metric left out returns to its
	// defaults.
	Metrics []anomalyMetricTuning `json:"metrics" api:"required"`
}

// anomalySettingsResponse is what GET and PUT /api/anomalies/settings
// answer.
type anomalySettingsResponse struct {
	// Metrics is every judged metric with the values in force.
	Metrics []anomalyMetricView `json:"metrics"`
	// The defaults, and the limits a tuning must stay within.
	DefaultBandWidth      float64 `json:"default_band_width"`
	MinBandWidth          float64 `json:"min_band_width"`
	MaxBandWidth          float64 `json:"max_band_width"`
	DefaultSustainMinutes int     `json:"default_sustain_minutes"`
	MinSustainMinutes     int     `json:"min_sustain_minutes"`
	MaxSustainMinutes     int     `json:"max_sustain_minutes"`
}

func (t anomalyMetricTuning) tuning() anomaly.Tuning {
	return anomaly.Tuning{K: t.BandWidth, Sustain: time.Duration(t.SustainMinutes) * time.Minute}
}

// anomalyMetrics is every judged metric, by key, as tuned.
func (s *Server) anomalyMetrics(ctx context.Context) (map[string]anomaly.Metric, error) {
	raw, err := s.store.GetSetting(ctx, settingAnomalyTuning)
	if err != nil {
		return nil, err
	}
	var stored []anomalyMetricTuning
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &stored); err != nil {
			s.logger.Warn("the stored anomaly tuning is not usable; judging with the defaults", "error", err)
		}
	}
	out := map[string]anomaly.Metric{}
	for _, m := range anomaly.Metrics {
		out[m.Key] = m
	}
	for _, t := range stored {
		if m, ok := out[t.Metric]; ok && t.tuning().Valid() {
			out[t.Metric] = m.Tuned(t.tuning())
		}
	}
	return out, nil
}

// GET /api/anomalies/settings — how each metric is judged.
func (s *Server) handleGetAnomalySettings(w http.ResponseWriter, r *http.Request) {
	metrics, err := s.anomalyMetrics(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, anomalySettingsResponse{
		// How a metric is judged says nothing about any endpoint, so this
		// lists every metric whatever sensors the caller may read.
		Metrics:          anomalyMetricViews(metrics, func(string) bool { return true }),
		DefaultBandWidth: anomaly.KOpen, MinBandWidth: anomaly.MinK, MaxBandWidth: anomaly.MaxK,
		DefaultSustainMinutes: int(anomaly.Sustain.Minutes()), MinSustainMinutes: int(anomaly.MinSustain.Minutes()),
		MaxSustainMinutes: int(anomaly.MaxSustain.Minutes())})
}

// PUT /api/anomalies/settings — tune how each metric is judged. Detection
// uses it from its next pass, within five minutes.
func (s *Server) handlePutAnomalySettings(w http.ResponseWriter, r *http.Request) {
	var req anomalySettingsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.Metrics == nil {
		http.Error(w, "metrics is required; an empty list returns every metric to its defaults", http.StatusBadRequest)
		return
	}
	seen := map[string]bool{}
	keep := []anomalyMetricTuning{}
	for _, t := range req.Metrics {
		m, ok := anomaly.Lookup(t.Metric)
		if !ok || seen[t.Metric] {
			http.Error(w, fmt.Sprintf("%q is not a metric, or is listed twice", t.Metric), http.StatusBadRequest)
			return
		}
		seen[t.Metric] = true
		t.BandWidth = math.Round(t.BandWidth*10) / 10
		if !t.tuning().Valid() {
			http.Error(w, fmt.Sprintf("%s: band_width is %g to %g and sustain_minutes %d to %d", m.Label,
				anomaly.MinK, anomaly.MaxK, int(anomaly.MinSustain.Minutes()), int(anomaly.MaxSustain.Minutes())), http.StatusBadRequest)
			return
		}
		if t.BandWidth == anomaly.KOpen {
			t.BandWidth = 0
		}
		if t.tuning().Sustain == anomaly.Sustain {
			t.SustainMinutes = 0
		}
		if t.BandWidth != 0 || t.SustainMinutes != 0 {
			keep = append(keep, t)
		}
	}
	raw, _ := json.Marshal(keep)
	who := auth.CurrentUser(r.Context()).Username
	if err := s.store.SetSetting(r.Context(), settingAnomalyTuning, string(raw), who); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "anomalies.settings", Actor: who, Target: "anomaly detection", Severity: "notice",
		Detail: map[string]any{"tuned": keep}})
	s.handleGetAnomalySettings(w, r)
}
