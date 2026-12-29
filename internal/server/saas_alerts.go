package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/saasmon"
	"github.com/mustra-dev/mustra/internal/store"
)

// Alerts when a SaaS app's score falls. An app is compared with itself: its
// score over the last hour against its score over the week before, for the
// whole fleet and for each site. Comparing with a fixed score instead would
// keep an app that has always been slow permanently in alarm, and miss a
// good one getting much worse.

const (
	saasAlertSource   = "SaaS Experience"
	saasAlertEvery    = 5 * time.Minute
	saasAlertWindow   = time.Hour
	saasAlertBaseline = 7 * 24 * time.Hour
	// The week's sums read every five-minute row in it, so they are kept for
	// an hour; an hour more or less does not change a week's score.
	saasAlertBaselineEvery = time.Hour
	// saasAlertMinEndpoints: one person's bad connection is not the app's
	// score falling.
	saasAlertMinEndpoints = 2
	// A baseline needs this many times the page loads a judgement does.
	saasAlertBaselineFactor = 3
	// saasAlertExpire closes an alert that has lasted this long: by then the
	// lower score is most of the week it is compared with.
	saasAlertExpire = saasAlertBaseline
	// saasAlertSilent closes one with too few page loads to judge for this
	// long. Nothing is known either way, so nobody is told it recovered.
	saasAlertSilent = 24 * time.Hour

	saasScoreDropDefault = 20
	saasScoreDropMin     = 5
	saasScoreDropMax     = 80
	saasMinLoadsDefault  = 30
	saasMinLoadsMin      = 10
	saasMinLoadsMax      = 100000
)

// saasScope is an app across the fleet (Site empty) or at one site.
type saasScope struct{ App, Site string }

type saasScopeScore struct {
	saasmon.Result
	Endpoints int
}

// saasScopeSums is what a scope measured, before any thresholds are applied:
// the usual sums are kept for an hour, and an app's thresholds may change
// meanwhile.
type saasScopeSums struct {
	saasmon.Totals
	Endpoints int
}

func (t saasScopeSums) score(sc saasmon.Scoring) saasScopeScore {
	return saasScopeScore{saasmon.Compute(t.Totals, sc), t.Endpoints}
}

// saasScopeTotals sums every app (or one) in a period, fleet-wide and per
// site. Endpoints with no site count toward the fleet only.
func (s *Server) saasScopeTotals(ctx context.Context, app string, since, until time.Time) (map[saasScope]saasScopeSums, error) {
	rows, err := s.store.SaaSRollup(ctx, store.SaaSRollupQuery{Since: since, Until: until, AppID: app, GroupBy: store.SaaSByAppSite})
	if err != nil {
		return nil, err
	}
	out := map[saasScope]saasScopeSums{}
	fleet := map[string]*saasmon.Totals{}
	endpoints := map[string]int{}
	for _, r := range rows {
		if fleet[r.Key] == nil {
			fleet[r.Key] = &saasmon.Totals{}
		}
		addTotals(fleet[r.Key], r.Totals)
		endpoints[r.Key] += r.Endpoints // an endpoint is at one site
		if r.Site != "" {
			out[saasScope{r.Key, r.Site}] = saasScopeSums{r.Totals, r.Endpoints}
		}
	}
	for app, t := range fleet {
		out[saasScope{App: app}] = saasScopeSums{*t, endpoints[app]}
	}
	return out, nil
}

type saasVerdict int

const (
	saasUnknown saasVerdict = iota // too little to judge
	saasSteady
	saasFell
	saasRecovered
)

// judgeSaaSScore compares a scope's score now with its usual one. open is
// its open alert, or nil. An alert opens when the score is drop points below
// usual, and clears only once it has won half of that back, so a score
// hovering at the edge is one alert rather than many.
func judgeSaaSScore(now saasScopeScore, usual *saasScopeScore, open *store.SaaSScoreAlert, drop, minLoads int) saasVerdict {
	if now.Score == nil || now.Navigations < int64(minLoads) || now.Endpoints < saasAlertMinEndpoints {
		return saasUnknown
	}
	if open != nil {
		// Against the score it fell from: the week now includes the fall.
		if *now.Score >= open.Usual-drop/2 {
			return saasRecovered
		}
		return saasSteady
	}
	if usual == nil || usual.Score == nil || usual.Navigations < int64(minLoads*saasAlertBaselineFactor) {
		return saasUnknown
	}
	if *now.Score <= *usual.Score-drop {
		return saasFell
	}
	return saasSteady
}

func (s *Server) saasAlertLoop(ctx context.Context) {
	ticker := time.NewTicker(saasAlertEvery)
	defer ticker.Stop()
	var usual map[saasScope]saasScopeSums
	var usualAt time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := time.Now()
		t := s.saasSettings(ctx)
		if t.Enabled && *t.ScoreAlerts && now.Sub(usualAt) >= saasAlertBaselineEvery {
			fresh, err := s.saasScopeTotals(ctx, "", now.Add(-saasAlertBaseline), now.Add(-saasAlertWindow))
			if err != nil {
				s.logger.Warn("SaaS score alerts: could not read the usual scores", "error", err)
				continue
			}
			usual, usualAt = fresh, now
		}
		if err := s.checkSaaSScores(ctx, now, usual); err != nil && ctx.Err() == nil {
			s.logger.Warn("SaaS score alerts failed", "error", err)
		}
	}
}

// checkSaaSScores is one pass: it opens and closes alerts, and tells people
// once about each.
func (s *Server) checkSaaSScores(ctx context.Context, now time.Time, usual map[saasScope]saasScopeSums) error {
	alerts, err := s.store.ListSaaSScoreAlerts(ctx)
	if err != nil {
		return err
	}
	t := s.saasSettings(ctx)
	if !t.Enabled || !*t.ScoreAlerts {
		for _, a := range alerts {
			if err := s.store.CloseSaaSScoreAlert(ctx, a.AppID, a.Site); err != nil {
				return err
			}
		}
		return nil
	}
	apps, err := s.store.ListSaaSApps(ctx)
	if err != nil {
		return err
	}
	sums, err := s.saasScopeTotals(ctx, "", now.Add(-saasAlertWindow), now)
	if err != nil {
		return err
	}
	byID := map[string]store.SaaSApp{}
	for _, a := range apps {
		byID[a.ID] = a
	}
	// Both sides of every comparison use the app's thresholds as they are
	// now, so changing them moves the two together.
	scores := map[saasScope]saasScopeScore{}
	for scope, t := range sums {
		if a, ok := byID[scope.App]; ok {
			scores[scope] = t.score(a.Scoring)
		}
	}
	open := map[saasScope]*store.SaaSScoreAlert{}
	for i, a := range alerts {
		open[saasScope{a.AppID, a.Site}] = &alerts[i]
	}
	names := map[string]string{}
	for _, a := range apps {
		names[a.ID] = a.Name
	}

	for scope, a := range open {
		if sc := byID[a.AppID].Scoring; byID[a.AppID].ID != "" && a.Scoring != sc {
			still, err := s.rescoreSaaSAlert(ctx, a, sc, t.ScoreDrop)
			if err != nil {
				return err
			}
			if !still {
				// Not a recovery, so nobody is told of one.
				if err := s.store.CloseSaaSScoreAlert(ctx, a.AppID, a.Site); err != nil {
					return err
				}
				continue
			}
			if err := s.store.UpdateSaaSScoreAlert(ctx, *a); err != nil {
				return err
			}
		}
		score := scores[scope]
		verdict := judgeSaaSScore(score, nil, a, t.ScoreDrop, t.MinPageLoads)
		switch {
		case verdict == saasRecovered:
			if err := s.store.CloseSaaSScoreAlert(ctx, a.AppID, a.Site); err != nil {
				return err
			}
			delete(open, scope)
			s.notify(ctx, "info", saasAlertSource, fmt.Sprintf("%s recovered %s", names[a.AppID], saasWhere(a.Site)),
				fmt.Sprintf("Its score is %d again, after falling to %d.", *score.Score, a.Lowest), saasAlertLink(a.AppID))
		case now.Sub(a.OpenedAt) >= saasAlertExpire, verdict == saasUnknown && now.Sub(a.JudgedAt) >= saasAlertSilent:
			if err := s.store.CloseSaaSScoreAlert(ctx, a.AppID, a.Site); err != nil {
				return err
			}
			// Left in open for this pass, so it is not opened again below
			// against a week that has yet to be read afresh.
		case verdict == saasSteady:
			a.Score, a.Lowest, a.JudgedAt = *score.Score, min(a.Lowest, *score.Score), now
			if err := s.store.UpdateSaaSScoreAlert(ctx, *a); err != nil {
				return err
			}
		}
	}

	fell := map[string][]saasScope{}
	for scope, score := range scores {
		if open[scope] != nil {
			continue
		}
		// An hour partly from before the app's thresholds changed is not
		// judged: stricter ones would make a fall of what was fine then.
		if at := byID[scope.App].ScoringChangedAt; at != nil && now.Sub(*at) < saasAlertWindow {
			continue
		}
		var before *saasScopeScore
		if u, ok := usual[scope]; ok {
			b := u.score(byID[scope.App].Scoring)
			before = &b
		}
		if judgeSaaSScore(score, before, nil, t.ScoreDrop, t.MinPageLoads) == saasFell {
			fell[scope.App] = append(fell[scope.App], scope)
		}
	}
	for app, scopes := range fell {
		sort.Slice(scopes, func(i, j int) bool { return scopes[i].Site < scopes[j].Site })
		// The fleet sorts first. While it has fallen its sites say nothing
		// more, so they are named in its alert rather than each raising one.
		var sites []string
		if fleet := (saasScope{App: app}); scopes[0] == fleet || open[fleet] != nil {
			for _, sc := range scopes {
				if sc.Site != "" {
					sites = append(sites, fmt.Sprintf("%s (%d)", sc.Site, *scores[sc].Score))
				}
			}
			if scopes[0] != fleet {
				continue
			}
			scopes = scopes[:1]
		}
		for _, sc := range scopes {
			scoring := byID[app].Scoring
			score, before := scores[sc], *usual[sc].score(scoring).Score
			a := store.SaaSScoreAlert{AppID: app, Site: sc.Site, OpenedAt: now, JudgedAt: now, Usual: before, Score: *score.Score, Lowest: *score.Score, Scoring: scoring}
			opened, err := s.store.OpenSaaSScoreAlert(ctx, a)
			if err != nil {
				return err
			}
			if !opened {
				continue
			}
			body := fmt.Sprintf("It was %d over the week before. The last hour had %d page loads from %d endpoints.", before, score.Navigations, score.Endpoints)
			if len(sites) > 0 {
				body += " Sites that fell: " + strings.Join(capList(sites, 6), ", ") + "."
			}
			s.notifyWithDetail(ctx, "warning", saasAlertSource, fmt.Sprintf("%s's score fell to %d %s", names[app], *score.Score, saasWhere(sc.Site)),
				body, saasAlertLink(app), "", map[string]any{"app_id": app, "app": names[app], "site": sc.Site, "score": *score.Score,
					"usual_score": before, "page_loads": score.Navigations, "endpoints": score.Endpoints})
		}
	}
	return nil
}

// rescoreSaaSAlert restates an open alert in the app's new thresholds, from
// what was measured before and when it opened; otherwise the score now would
// be compared with one on another scale, and changing thresholds could
// announce a recovery. It reports false when, by the new thresholds, there
// was no fall, or the measurements are gone.
func (s *Server) rescoreSaaSAlert(ctx context.Context, a *store.SaaSScoreAlert, sc saasmon.Scoring, drop int) (bool, error) {
	scope, fell := saasScope{a.AppID, a.Site}, a.OpenedAt.Add(-saasAlertWindow)
	before, err := s.saasScopeTotals(ctx, a.AppID, a.OpenedAt.Add(-saasAlertBaseline), fell)
	if err != nil {
		return false, err
	}
	after, err := s.saasScopeTotals(ctx, a.AppID, fell, a.OpenedAt)
	if err != nil {
		return false, err
	}
	usual, low := before[scope].score(sc).Score, after[scope].score(sc).Score
	if usual == nil || low == nil || *low >= *usual-drop/2 {
		return false, nil
	}
	a.Usual, a.Score, a.Lowest, a.Scoring = *usual, *low, *low, sc
	return true, nil
}

func saasWhere(site string) string {
	if site == "" {
		return "across the fleet"
	}
	return "at " + site
}

func saasAlertLink(app string) string { return "/saas?app=" + app + "#overview" }

// guideSaaS is the Guide's evaluator for apps whose score has fallen.
func (s *Server) guideSaaS(ctx context.Context) ([]guideItem, error) {
	t := s.saasSettings(ctx)
	if !t.Enabled || !*t.ScoreAlerts {
		return nil, nil
	}
	alerts, err := s.store.ListSaaSScoreAlerts(ctx)
	if err != nil || len(alerts) == 0 {
		return nil, err
	}
	apps, err := s.store.ListSaaSApps(ctx)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, a := range apps {
		names[a.ID] = a.Name
	}
	var out []guideItem
	for _, a := range alerts {
		out = append(out, guideItem{key: "score:" + a.AppID + ":" + a.Site, kind: "observation", severity: "medium",
			title:  fmt.Sprintf("%s's score has fallen %s", names[a.AppID], saasWhere(a.Site)),
			detail: fmt.Sprintf("%d, from %d over the week before it fell. It clears at %d.", a.Score, a.Usual, a.Usual-t.ScoreDrop/2),
			link:   saasAlertLink(a.AppID)})
	}
	return out, nil
}
