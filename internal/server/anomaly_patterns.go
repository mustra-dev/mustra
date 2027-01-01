package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/anomaly"
	"github.com/mustra-dev/mustra/internal/store"
)

// Fleet patterns: the same metric moving the same way on several endpoints
// at once, which is one thing to look at rather than many. When one opens it
// raises a notification, which is what starts event-triggered playbooks and
// reaches the integrations, and it stays in the Guide while it lasts.

const (
	// anomaliesSource is what a playbook trigger names to start on a fleet
	// pattern.
	anomaliesSource = "Anomalies"
	// anomalyPatternMin is how many endpoints make a pattern, counting only
	// anomalies nobody has acknowledged or suppressed.
	anomalyPatternMin = 2
	// anomalyPatternSettle is how long a pattern must stay smaller than that
	// before it closes: an endpoint that settles and starts again within the
	// hour is the same pattern, not news.
	anomalyPatternSettle = time.Hour
	// Set once the patterns open when this was first switched on have been
	// recorded: they are not news, so an upgrade announces nothing.
	settingAnomalyPatternsSeeded = "anomalies.patterns_seeded"
)

// anomalyPattern is a group as the fleet shows it now, with the hostnames of
// its active members, worst first.
type anomalyPattern struct {
	anomaly.Group
	Hosts []string
}

func (p anomalyPattern) title() string {
	m, _ := anomaly.Lookup(p.Metric)
	where := "above"
	if p.Direction == anomaly.Low {
		where = "below"
	}
	return fmt.Sprintf("%s %s normal on %d endpoint(s)", m.Label, where, p.Active)
}

func (p anomalyPattern) detail() string {
	out := strings.Join(capList(p.Hosts, 6), ", ") + "."
	if p.Change != "" {
		out += fmt.Sprintf(" %d of them had %s finish in the day before.", p.ChangeEndpoints, p.Change)
	}
	return out
}

func (p anomalyPattern) link() string { return "/anomalies?group=" + p.Key + "#anomalies" }

// anomalyPatterns groups every open anomaly, by group key.
func (s *Server) anomalyPatterns(ctx context.Context, now time.Time) (map[string]anomalyPattern, error) {
	suppressor, err := s.anomalySuppressor(ctx, now)
	if err != nil {
		return nil, err
	}
	rows, err := s.store.ListAnomalies(ctx, store.AnomalyFilter{State: "open", Whole: true})
	if err != nil {
		return nil, err
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Score > rows[j].Score })
	var items []anomaly.Item
	hosts := map[string][]string{}
	for _, a := range rows {
		quiet := a.AcknowledgedAt != nil || suppressor(a.AgentID, a.Metric) != ""
		items = append(items, anomaly.Item{ID: a.ID, AgentID: a.AgentID, Metric: a.Metric, Direction: a.Direction,
			Level: a.Severity, Score: a.Score, Change: a.Change, Quiet: quiet})
		if !quiet {
			k := anomaly.GroupKey(a.Metric, a.Direction)
			hosts[k] = append(hosts[k], firstNonEmpty(a.Hostname, a.AgentID))
		}
	}
	out := map[string]anomalyPattern{}
	for _, g := range anomaly.GroupItems(items) {
		out[g.Key] = anomalyPattern{Group: g, Hosts: hosts[g.Key]}
	}
	return out, nil
}

// trackAnomalyPatterns opens and closes patterns, and announces each once,
// when it opens.
func (s *Server) trackAnomalyPatterns(ctx context.Context, now time.Time) error {
	patterns, err := s.anomalyPatterns(ctx, now)
	if err != nil {
		return err
	}
	open, err := s.store.OpenAnomalyPatterns(ctx)
	if err != nil {
		return err
	}
	seeded, err := s.store.GetSetting(ctx, settingAnomalyPatternsSeeded)
	if err != nil {
		return err
	}
	for key, below := range open {
		p := patterns[key]
		switch {
		case p.Active >= anomalyPatternMin:
			if below != nil {
				err = s.store.MarkAnomalyPattern(ctx, key, nil)
			}
		case p.Active == 0 && p.Endpoints > 0:
			// Everybody left in it is acknowledged or suppressed: somebody has
			// looked, and there is nothing to wait for.
			err = s.store.CloseAnomalyPattern(ctx, key)
		case below == nil:
			err = s.store.MarkAnomalyPattern(ctx, key, &now)
		case now.Sub(*below) >= anomalyPatternSettle:
			err = s.store.CloseAnomalyPattern(ctx, key)
		}
		if err != nil {
			return err
		}
	}
	for key, p := range patterns {
		if _, already := open[key]; already || p.Active < anomalyPatternMin {
			continue
		}
		opened, err := s.store.OpenAnomalyPattern(ctx, key, now)
		if err != nil {
			return err
		}
		if !opened || seeded == "" {
			continue
		}
		severity := map[string]string{anomaly.SevCritical: "critical", anomaly.SevLow: "notice"}[p.Level]
		s.notifyWithDetail(ctx, firstNonEmpty(severity, "warning"), anomaliesSource, p.title(), p.detail(), p.link(), "",
			map[string]any{"pattern": key, "metric": p.Metric, "direction": p.Direction, "endpoints": p.Active,
				"severity": p.Level, "hostnames": capList(p.Hosts, 50), "change": p.Change})
	}
	if seeded == "" {
		return s.store.SetSetting(ctx, settingAnomalyPatternsSeeded, "done", "system")
	}
	return nil
}

// guideAnomalies is the Guide's evaluator for open patterns.
func (s *Server) guideAnomalies(ctx context.Context) ([]guideItem, error) {
	open, err := s.store.OpenAnomalyPatterns(ctx)
	if err != nil || len(open) == 0 {
		return nil, err
	}
	patterns, err := s.anomalyPatterns(ctx, time.Now())
	if err != nil {
		return nil, err
	}
	var out []guideItem
	for key := range open {
		p := patterns[key]
		if p.Active == 0 {
			continue // settled, acknowledged or suppressed since the last pass
		}
		out = append(out, guideItem{key: key, kind: "observation", severity: p.Level, title: p.title(), detail: p.detail(),
			link: p.link(), count: p.Active})
	}
	return out, nil
}
