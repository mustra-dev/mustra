package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/saasmon"
)

// SaaSScoreAlert is one app's score having fallen, fleet-wide (Site empty)
// or at one site.
type SaaSScoreAlert struct {
	AppID    string
	Site     string
	OpenedAt time.Time
	JudgedAt time.Time // when there were last enough page loads to judge it
	Usual    int       // the score it fell from
	Score    int       // the latest
	Lowest   int
	Scoring  saasmon.Scoring // what the three scores were computed with
}

func (s *Store) ListSaaSScoreAlerts(ctx context.Context) ([]SaaSScoreAlert, error) {
	rows, err := s.pool.Query(ctx, `SELECT app_id, site, opened_at, judged_at, usual, score, lowest, scoring FROM saas_score_alerts ORDER BY app_id, site`)
	if err != nil {
		return nil, fmt.Errorf("list saas score alerts: %w", err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (SaaSScoreAlert, error) {
		var a SaaSScoreAlert
		var sc *saasmon.Scoring
		err := row.Scan(&a.AppID, &a.Site, &a.OpenedAt, &a.JudgedAt, &a.Usual, &a.Score, &a.Lowest, &sc)
		a.Scoring = saasScoringOrDefault(sc)
		return a, err
	})
}

// OpenSaaSScoreAlert records an alert and reports whether this call did, so
// that it is announced once. An app deleted meanwhile records nothing.
func (s *Store) OpenSaaSScoreAlert(ctx context.Context, a SaaSScoreAlert) (bool, error) {
	tag, err := s.pool.Exec(ctx, `INSERT INTO saas_score_alerts (app_id, site, opened_at, judged_at, usual, score, lowest, scoring)
		SELECT id, $2, $3, $4, $5, $6, $7, $8 FROM saas_apps WHERE id = $1 ON CONFLICT DO NOTHING`,
		a.AppID, a.Site, a.OpenedAt, a.JudgedAt, a.Usual, a.Score, a.Lowest, saasScoringArg(a.Scoring))
	if err != nil {
		return false, fmt.Errorf("open saas score alert: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) UpdateSaaSScoreAlert(ctx context.Context, a SaaSScoreAlert) error {
	if _, err := s.pool.Exec(ctx, `UPDATE saas_score_alerts SET judged_at = $3, score = $4, lowest = $5, usual = $6, scoring = $7 WHERE app_id = $1 AND site = $2`,
		a.AppID, a.Site, a.JudgedAt, a.Score, a.Lowest, a.Usual, saasScoringArg(a.Scoring)); err != nil {
		return fmt.Errorf("update saas score alert: %w", err)
	}
	return nil
}

func (s *Store) CloseSaaSScoreAlert(ctx context.Context, appID, site string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM saas_score_alerts WHERE app_id = $1 AND site = $2`, appID, site); err != nil {
		return fmt.Errorf("close saas score alert: %w", err)
	}
	return nil
}
