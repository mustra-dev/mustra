package store

import (
	"context"
	"fmt"
	"time"
)

// OpenAnomalyPatterns returns the open fleet patterns by key, each with when
// it last became too small to be one (nil while it still is).
func (s *Store) OpenAnomalyPatterns(ctx context.Context) (map[string]*time.Time, error) {
	rows, err := s.pool.Query(ctx, `SELECT key, below_since FROM anomaly_patterns`)
	if err != nil {
		return nil, fmt.Errorf("list anomaly patterns: %w", err)
	}
	defer rows.Close()
	out := map[string]*time.Time{}
	for rows.Next() {
		var key string
		var below *time.Time
		if err := rows.Scan(&key, &below); err != nil {
			return nil, fmt.Errorf("scan anomaly pattern: %w", err)
		}
		out[key] = below
	}
	return out, rows.Err()
}

// OpenAnomalyPattern records a pattern as open and reports whether this call
// did, so that it is announced once.
func (s *Store) OpenAnomalyPattern(ctx context.Context, key string, at time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `INSERT INTO anomaly_patterns (key, opened_at) VALUES ($1, $2) ON CONFLICT DO NOTHING`, key, at)
	if err != nil {
		return false, fmt.Errorf("open anomaly pattern: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// MarkAnomalyPattern records since when an open pattern has been too small,
// or with nil that it no longer is.
func (s *Store) MarkAnomalyPattern(ctx context.Context, key string, below *time.Time) error {
	if _, err := s.pool.Exec(ctx, `UPDATE anomaly_patterns SET below_since = $2 WHERE key = $1`, key, below); err != nil {
		return fmt.Errorf("mark anomaly pattern: %w", err)
	}
	return nil
}

func (s *Store) CloseAnomalyPattern(ctx context.Context, key string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM anomaly_patterns WHERE key = $1`, key); err != nil {
		return fmt.Errorf("close anomaly pattern: %w", err)
	}
	return nil
}
