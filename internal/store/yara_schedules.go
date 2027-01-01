package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// YaraSchedule starts the same YARA scan on a cadence.
type YaraSchedule struct {
	ID   string `json:"id" api:"readonly"`
	Name string `json:"name" api:"required"`

	// Paths, RuleIDs, Exclude, MaxFileBytes and TimeBudgetSeconds are what
	// POST /api/hunt/rules/scan takes. A rule that is disabled or deleted
	// later is left out of the scans; with no rule named, each scan uses
	// every rule enabled at the time.
	Paths             []string `json:"paths" api:"required"`
	RuleIDs           []string `json:"rule_ids"`
	Exclude           []string `json:"exclude"`
	MaxFileBytes      int64    `json:"max_file_bytes"`
	TimeBudgetSeconds int      `json:"time_budget_seconds"`

	// AllEndpoints scans every online endpoint in the author's reach. With
	// it off, only AgentIDs and the members GroupIDs have when the schedule
	// fires are scanned: a deleted group has none.
	AllEndpoints bool     `json:"all_endpoints"`
	AgentIDs     []string `json:"agent_ids"`
	GroupIDs     []string `json:"group_ids"`

	Kind      string     `json:"kind"` // once | daily | weekly
	RunAt     *time.Time `json:"run_at,omitempty"`
	TimeOfDay string     `json:"time_of_day"` // HH:MM in timezone
	Weekday   *int       `json:"weekday,omitempty"`
	// Timezone is the IANA name of the zone time_of_day and weekday are in,
	// such as Europe/Berlin. A request with a time_of_day and no timezone
	// means UTC.
	Timezone string `json:"timezone"`

	Enabled   bool       `json:"enabled"`
	LastRunAt *time.Time `json:"last_run_at,omitempty" api:"readonly"`
	NextRunAt *time.Time `json:"next_run_at,omitempty" api:"readonly"`
	// LastResult says what the last firing did, or why it did nothing.
	LastResult string    `json:"last_result" api:"readonly"`
	CreatedAt  time.Time `json:"created_at" api:"readonly"`
	// CreatedBy is whoever saved it last. It fires with their permission
	// and management rights as they are then.
	CreatedBy string `json:"created_by" api:"readonly"`
}

const yaraScheduleColumns = `id, name, paths, rule_ids, exclude, max_file_bytes, time_budget_seconds, all_endpoints,
	agent_ids, group_ids, kind, run_at, time_of_day, weekday, timezone, enabled, last_run_at, next_run_at, last_result, created_at, created_by`

func scanYaraSchedule(row pgx.Row) (YaraSchedule, error) {
	var y YaraSchedule
	err := row.Scan(&y.ID, &y.Name, &y.Paths, &y.RuleIDs, &y.Exclude, &y.MaxFileBytes, &y.TimeBudgetSeconds, &y.AllEndpoints,
		&y.AgentIDs, &y.GroupIDs, &y.Kind, &y.RunAt, &y.TimeOfDay, &y.Weekday, &y.Timezone, &y.Enabled, &y.LastRunAt, &y.NextRunAt,
		&y.LastResult, &y.CreatedAt, &y.CreatedBy)
	return y, err
}

func (s *Store) queryYaraSchedules(ctx context.Context, tail string, args ...any) ([]YaraSchedule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+yaraScheduleColumns+` FROM yara_schedules `+tail, args...)
	if err != nil {
		return nil, fmt.Errorf("list yara schedules: %w", err)
	}
	defer rows.Close()
	out := []YaraSchedule{}
	for rows.Next() {
		y, err := scanYaraSchedule(rows)
		if err != nil {
			return nil, fmt.Errorf("scan yara schedule: %w", err)
		}
		out = append(out, y)
	}
	return out, rows.Err()
}

func (s *Store) ListYaraSchedules(ctx context.Context) ([]YaraSchedule, error) {
	return s.queryYaraSchedules(ctx, `ORDER BY lower(name)`)
}

// DueYaraSchedules returns enabled schedules whose next run has arrived.
func (s *Store) DueYaraSchedules(ctx context.Context, now time.Time) ([]YaraSchedule, error) {
	return s.queryYaraSchedules(ctx, `WHERE enabled AND next_run_at <= $1 ORDER BY next_run_at`, now)
}

// GetYaraSchedule returns one schedule, or nil.
func (s *Store) GetYaraSchedule(ctx context.Context, id string) (*YaraSchedule, error) {
	y, err := scanYaraSchedule(s.pool.QueryRow(ctx, `SELECT `+yaraScheduleColumns+` FROM yara_schedules WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get yara schedule: %w", err)
	}
	return &y, nil
}

func (y YaraSchedule) args() []any {
	return []any{y.ID, y.Name, nonNilStrings(y.Paths), nonNilStrings(y.RuleIDs), nonNilStrings(y.Exclude), y.MaxFileBytes,
		y.TimeBudgetSeconds, y.AllEndpoints, nonNilStrings(y.AgentIDs), nonNilStrings(y.GroupIDs), y.Kind, y.RunAt,
		y.TimeOfDay, y.Weekday, y.Enabled, y.NextRunAt, y.CreatedBy, y.Timezone}
}

func (s *Store) CreateYaraSchedule(ctx context.Context, y YaraSchedule) (*YaraSchedule, error) {
	out, err := scanYaraSchedule(s.pool.QueryRow(ctx, `
INSERT INTO yara_schedules (id, name, paths, rule_ids, exclude, max_file_bytes, time_budget_seconds, all_endpoints,
	agent_ids, group_ids, kind, run_at, time_of_day, weekday, enabled, next_run_at, created_by, timezone)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
RETURNING `+yaraScheduleColumns, y.args()...))
	if err != nil {
		return nil, fmt.Errorf("create yara schedule: %w", err)
	}
	return &out, nil
}

// UpdateYaraSchedule replaces the schedule y.ID names, and returns nil when
// there is none.
func (s *Store) UpdateYaraSchedule(ctx context.Context, y YaraSchedule) (*YaraSchedule, error) {
	out, err := scanYaraSchedule(s.pool.QueryRow(ctx, `
UPDATE yara_schedules SET name = $2, paths = $3, rule_ids = $4, exclude = $5, max_file_bytes = $6, time_budget_seconds = $7,
	all_endpoints = $8, agent_ids = $9, group_ids = $10, kind = $11, run_at = $12, time_of_day = $13, weekday = $14,
	enabled = $15, next_run_at = $16, created_by = $17, timezone = $18
WHERE id = $1 RETURNING `+yaraScheduleColumns, y.args()...))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("update yara schedule: %w", err)
	}
	return &out, nil
}

func (s *Store) DeleteYaraSchedule(ctx context.Context, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM yara_schedules WHERE id = $1`, id)
	if err != nil {
		return false, fmt.Errorf("delete yara schedule: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// BookYaraSchedule records the firing that was due at firedFor and sets the
// next one, as MarkScheduledActionRun does: false when the schedule was
// edited, paused or deleted since it was read. A one-off (nil next) is
// disabled.
func (s *Store) BookYaraSchedule(ctx context.Context, id string, firedFor *time.Time, ranAt time.Time, next *time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
UPDATE yara_schedules SET last_run_at = $2, next_run_at = $3::timestamptz, enabled = $3::timestamptz IS NOT NULL, last_result = ''
WHERE id = $1 AND enabled AND next_run_at = $4::timestamptz`, id, ranAt, next, firedFor)
	if err != nil {
		return false, fmt.Errorf("book yara schedule: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// SetYaraScheduleResult records what a firing did.
func (s *Store) SetYaraScheduleResult(ctx context.Context, id, result string) error {
	if _, err := s.pool.Exec(ctx, `UPDATE yara_schedules SET last_result = $2 WHERE id = $1`, id, result); err != nil {
		return fmt.Errorf("record yara schedule result: %w", err)
	}
	return nil
}

// OpenYaraScheduleScans returns the endpoints with a scan from this schedule,
// requested since since, that has not reported an end.
func (s *Store) OpenYaraScheduleScans(ctx context.Context, scheduleID string, since time.Time) (map[string]bool, error) {
	rows, err := s.pool.Query(ctx, `
SELECT DISTINCT agent_id FROM yara_scans
WHERE schedule_id = $1 AND schedule_id <> '' AND finished_at IS NULL AND requested_at > $2`, scheduleID, since)
	if err != nil {
		return nil, fmt.Errorf("open yara schedule scans: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
