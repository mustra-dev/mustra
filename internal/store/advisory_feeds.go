package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// LoadAdvisoryFeed returns a distribution's advisories as they were last
// fetched, nothing when they never were.
func (s *Store) LoadAdvisoryFeed(ctx context.Context, name string) ([]byte, time.Time, error) {
	var data []byte
	var at time.Time
	err := s.pool.QueryRow(ctx, `SELECT data, fetched_at FROM advisory_feeds WHERE name = $1`, name).Scan(&data, &at)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("load advisory feed: %w", err)
	}
	return data, at, nil
}

func (s *Store) SaveAdvisoryFeed(ctx context.Context, name string, data []byte, fetchedAt time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO advisory_feeds (name, fetched_at, data) VALUES ($1, $2, $3)
ON CONFLICT (name) DO UPDATE SET fetched_at = EXCLUDED.fetched_at, data = EXCLUDED.data`, name, fetchedAt, data)
	if err != nil {
		return fmt.Errorf("save advisory feed: %w", err)
	}
	return nil
}
