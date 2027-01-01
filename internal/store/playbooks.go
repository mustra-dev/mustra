package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

// Playbooks, their runs, and the per-endpoint per-step results a run
// produces. See schema.sql for why steps are JSON and why a run copies
// them rather than referencing the playbook.

type Playbook struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	OS          string `json:"os"`
	GroupID     string `json:"group_id"`
	GroupName   string `json:"group_name,omitempty"`
	// See EnforcePolicy.GroupDeleted: a playbook that lost its group targets
	// nothing rather than everything.
	GroupDeleted bool            `json:"group_deleted"`
	Steps        json.RawMessage `json:"steps"`
	StepCount    int             `json:"step_count"`
	Enabled      bool            `json:"enabled"`

	ScheduleKind string `json:"schedule_kind"`
	TimeOfDay    string `json:"time_of_day"`
	Weekday      *int   `json:"weekday,omitempty"`
	// Timezone is the IANA name of the zone TimeOfDay and Weekday are in.
	Timezone  string     `json:"timezone"`
	NextRunAt *time.Time `json:"next_run_at,omitempty"`
	LastRunAt *time.Time `json:"last_run_at,omitempty"`
	// WakeMinutes, when above zero, makes each scheduled run wake the
	// playbook's offline targets first and start that many minutes later.
	// WakeStartedAt is set while a run is in that wait.
	WakeMinutes   int        `json:"wake_minutes"`
	WakeStartedAt *time.Time `json:"wake_started_at,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	CreatedBy string    `json:"created_by"`
	UpdatedAt time.Time `json:"updated_at"`
	UpdatedBy string    `json:"updated_by"`
}

type PlaybookRun struct {
	ID          string          `json:"id"`
	PlaybookID  string          `json:"playbook_id"`
	Name        string          `json:"name"`
	Steps       json.RawMessage `json:"steps"`
	TargetDesc  string          `json:"target_desc"`
	AgentCount  int             `json:"agent_count"`
	Status      string          `json:"status"`
	TriggeredBy string          `json:"triggered_by"`
	StartedAt   time.Time       `json:"started_at"`
	FinishedAt  *time.Time      `json:"finished_at"`
	// RequesterID is the account that started the run, also when an API token
	// of it did; empty for a schedule, a trigger and a run from before 1.45.
	RequesterID string `json:"-"`
}

type PlaybookStepResult struct {
	RunID      string     `json:"run_id"`
	AgentID    string     `json:"agent_id"`
	Hostname   string     `json:"hostname"`
	StepIndex  int        `json:"step_index"`
	StepName   string     `json:"step_name"`
	Kind       string     `json:"kind"`
	Status     string     `json:"status"`
	Detail     string     `json:"detail"`
	StartedAt  time.Time  `json:"started_at"`
	FinishedAt *time.Time `json:"finished_at"`
}

const playbookColumns = `p.id, p.name, p.description, p.os, coalesce(p.group_id,''), coalesce(g.name,''),
       p.group_deleted, p.steps, p.enabled, p.schedule_kind, p.time_of_day, p.weekday, p.next_run_at, p.last_run_at,
       p.wake_minutes, p.wake_started_at, p.created_at, p.created_by, p.updated_at, p.updated_by, p.timezone`

func scanPlaybook(scan func(dest ...any) error) (Playbook, error) {
	var p Playbook
	var steps []byte
	err := scan(&p.ID, &p.Name, &p.Description, &p.OS, &p.GroupID, &p.GroupName,
		&p.GroupDeleted, &steps, &p.Enabled, &p.ScheduleKind, &p.TimeOfDay, &p.Weekday, &p.NextRunAt, &p.LastRunAt,
		&p.WakeMinutes, &p.WakeStartedAt, &p.CreatedAt, &p.CreatedBy, &p.UpdatedAt, &p.UpdatedBy, &p.Timezone)
	if err != nil {
		return p, err
	}
	p.Steps = steps
	var parsed []map[string]any
	_ = json.Unmarshal(steps, &parsed)
	p.StepCount = len(parsed)
	return p, nil
}

func (s *Store) ListPlaybooks(ctx context.Context) ([]Playbook, error) {
	rows, err := s.pool.Query(ctx, `
SELECT `+playbookColumns+`
FROM playbooks p LEFT JOIN computer_groups g ON g.id = p.group_id
ORDER BY lower(p.name)`)
	if err != nil {
		return nil, fmt.Errorf("list playbooks: %w", err)
	}
	defer rows.Close()
	out := []Playbook{}
	for rows.Next() {
		p, err := scanPlaybook(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("scan playbook: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetPlaybook(ctx context.Context, id string) (*Playbook, error) {
	row := s.pool.QueryRow(ctx, `
SELECT `+playbookColumns+`
FROM playbooks p LEFT JOIN computer_groups g ON g.id = p.group_id WHERE p.id = $1`, id)
	p, err := scanPlaybook(row.Scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		// Distinguished from "not found" deliberately: a connection reset
		// read as absence made a save audit itself as a create, and made a
		// playbook step report "no such playbook" for what was a database
		// problem.
		return nil, fmt.Errorf("get playbook: %w", err)
	}
	return &p, nil
}

// UpdatePlaybookSteps replaces a playbook's steps and nothing else: not its
// schedule, nor that its group was deleted, which UpsertPlaybook clears as a
// deliberate choice of new targets. It fails if the steps are no longer
// was, because somebody edited the playbook meanwhile.
func (s *Store) UpdatePlaybookSteps(ctx context.Context, id string, was, steps []byte, by string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE playbooks SET steps = $3, updated_at = now(), updated_by = $4
WHERE id = $1 AND steps = $2::jsonb`, id, was, steps, by)
	if err != nil {
		return fmt.Errorf("update playbook steps: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return errors.New("the playbook was changed or deleted meanwhile; look at it and try again")
	}
	return nil
}

func (s *Store) UpsertPlaybook(ctx context.Context, p Playbook, nextRun *time.Time) error {
	var group *string
	if p.GroupID != "" {
		group = &p.GroupID
	}
	steps := []byte(p.Steps)
	if len(steps) == 0 {
		steps = []byte("[]")
	}
	waiting := inWakeWait("playbooks", "schedule_kind", "playbooks.time_of_day = EXCLUDED.time_of_day AND playbooks.timezone = EXCLUDED.timezone")
	_, err := s.pool.Exec(ctx, `
INSERT INTO playbooks (id, name, description, os, group_id, steps, enabled,
                       schedule_kind, time_of_day, weekday, next_run_at, created_by, updated_by, wake_minutes, timezone)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$12,$13,$14)
ON CONFLICT (id) DO UPDATE SET
  name = EXCLUDED.name, description = EXCLUDED.description, os = EXCLUDED.os,
  group_id = EXCLUDED.group_id, steps = EXCLUDED.steps, enabled = EXCLUDED.enabled,
  schedule_kind = EXCLUDED.schedule_kind, time_of_day = EXCLUDED.time_of_day,
  weekday = EXCLUDED.weekday, timezone = EXCLUDED.timezone,
  next_run_at = CASE WHEN `+waiting+` THEN playbooks.next_run_at ELSE EXCLUDED.next_run_at END,
  wake_started_at = CASE WHEN `+waiting+` THEN playbooks.wake_started_at END,
  wake_minutes = EXCLUDED.wake_minutes,
  updated_at = now(), updated_by = EXCLUDED.updated_by,
  group_deleted = false`,
		p.ID, p.Name, p.Description, p.OS, group, steps, p.Enabled,
		p.ScheduleKind, p.TimeOfDay, p.Weekday, nextRun, p.UpdatedBy, p.WakeMinutes, orUTC(p.Timezone))
	if err != nil {
		return fmt.Errorf("upsert playbook: %w", err)
	}
	return nil
}

func (s *Store) DeletePlaybook(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM playbooks WHERE id = $1`, id)
	return err
}

// DuePlaybooks returns the enabled playbooks whose next run has arrived.
func (s *Store) DuePlaybooks(ctx context.Context, now time.Time) ([]Playbook, error) {
	rows, err := s.pool.Query(ctx, `
SELECT `+playbookColumns+`
FROM playbooks p LEFT JOIN computer_groups g ON g.id = p.group_id
WHERE p.enabled AND p.next_run_at IS NOT NULL AND p.next_run_at <= $1`, now)
	if err != nil {
		return nil, fmt.Errorf("list due playbooks: %w", err)
	}
	defer rows.Close()
	out := []Playbook{}
	for rows.Next() {
		p, err := scanPlaybook(rows.Scan)
		if err != nil {
			return nil, fmt.Errorf("scan due playbook: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// MarkPlaybookRun books the scheduled run that was due at firedFor and sets
// the next one. It reports false, changing nothing, when that run is no
// longer due: the playbook was edited, disabled or deleted since it was read,
// or lost its group.
func (s *Store) MarkPlaybookRun(ctx context.Context, id string, firedFor *time.Time, ranAt time.Time, next *time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE playbooks SET last_run_at = $2, next_run_at = $3, wake_started_at = NULL
WHERE id = $1 AND enabled AND next_run_at = $4::timestamptz`, id, ranAt, next, firedFor)
	if err != nil {
		return false, fmt.Errorf("mark playbook run: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// SetPlaybookWakeStarted marks the scheduled run due at firedFor as waiting
// for the endpoints it woke. It reports false when that run is no longer due.
func (s *Store) SetPlaybookWakeStarted(ctx context.Context, id string, firedFor *time.Time, at time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE playbooks SET wake_started_at = $2
WHERE id = $1 AND enabled AND next_run_at = $3::timestamptz`, id, at, firedFor)
	if err != nil {
		return false, fmt.Errorf("set playbook wake start: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

func (s *Store) StartPlaybookRun(ctx context.Context, r PlaybookRun) error {
	steps := []byte(r.Steps)
	if len(steps) == 0 {
		steps = []byte("[]")
	}
	_, err := s.pool.Exec(ctx, `
INSERT INTO playbook_runs (id, playbook_id, name, steps, target_desc, agent_count, triggered_by, requester_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		r.ID, nullable(r.PlaybookID), r.Name, steps, r.TargetDesc, r.AgentCount, r.TriggeredBy, r.RequesterID)
	if err != nil {
		return fmt.Errorf("start playbook run: %w", err)
	}
	return nil
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// FinishPlaybookRun closes a run that is still open, and reports whether it
// was.
func (s *Store) FinishPlaybookRun(ctx context.Context, id, status string) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE playbook_runs SET status = $2, finished_at = now() WHERE id = $1 AND finished_at IS NULL`, id, status)
	if err != nil {
		return false, fmt.Errorf("finish playbook run: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// OpenPlaybookRunIDs is every run that has not finished, the oldest first.
func (s *Store) OpenPlaybookRunIDs(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM playbook_runs WHERE finished_at IS NULL ORDER BY started_at`)
	if err != nil {
		return nil, fmt.Errorf("list open playbook runs: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("list open playbook runs: %w", err)
	}
	return ids, nil
}

// SetPlaybookRunStatus changes a run's status without closing it. A run
// parked at an approval gate is not finished — writing finished_at would
// make it look like one, and every count of "what is still going" would be
// wrong from then on.
func (s *Store) SetPlaybookRunStatus(ctx context.Context, id, status string) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE playbook_runs SET status = $2 WHERE id = $1 AND finished_at IS NULL`, id, status)
	return err
}

func (s *Store) ListPlaybookRuns(ctx context.Context, limit int) ([]PlaybookRun, error) {
	if limit <= 0 {
		limit = 50
	}
	return s.ListPlaybookRunsSince(ctx, time.Time{}, limit)
}

// historyWindow is the part of a query that picks which rows of a history to
// read when there are more than limit: the newest, or with a since the oldest
// from there on. A reader that carries on from its last row then comes to the
// rest the next time; the newest would have it skip what lies between.
func historyWindow(column string, since time.Time, limit int) (string, []any) {
	if since.IsZero() {
		return `ORDER BY ` + column + ` DESC LIMIT $1`, []any{limit}
	}
	return `WHERE ` + column + ` >= $2 ORDER BY ` + column + ` LIMIT $1`, []any{limit, since}
}

// ListPlaybookRunsSince is the runs started at since or later; see
// historyWindow for which ones when there are more than limit.
func (s *Store) ListPlaybookRunsSince(ctx context.Context, since time.Time, limit int) ([]PlaybookRun, error) {
	window, args := historyWindow("started_at", since, limit)
	rows, err := s.pool.Query(ctx, `
SELECT id, coalesce(playbook_id,''), name, steps, target_desc, agent_count, status,
       triggered_by, started_at, finished_at
FROM (SELECT * FROM playbook_runs `+window+`) r ORDER BY started_at DESC`, args...)
	if err != nil {
		return nil, fmt.Errorf("list playbook runs: %w", err)
	}
	defer rows.Close()
	out := []PlaybookRun{}
	for rows.Next() {
		var r PlaybookRun
		var steps []byte
		if err := rows.Scan(&r.ID, &r.PlaybookID, &r.Name, &steps, &r.TargetDesc,
			&r.AgentCount, &r.Status, &r.TriggeredBy, &r.StartedAt, &r.FinishedAt); err != nil {
			return nil, fmt.Errorf("scan playbook run: %w", err)
		}
		r.Steps = steps
		out = append(out, r)
	}
	return out, rows.Err()
}

// CountPlaybookRuns counts every run kept.
func (s *Store) CountPlaybookRuns(ctx context.Context) (int, error) {
	return s.countRows(ctx, "playbook_runs")
}

// countRows is how many rows a table has, for a list that shows only the
// newest of them.
func (s *Store) countRows(ctx context.Context, table string) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*)::int FROM `+table).Scan(&n); err != nil {
		return 0, fmt.Errorf("count %s: %w", table, err)
	}
	return n, nil
}

func (s *Store) GetPlaybookRun(ctx context.Context, id string) (*PlaybookRun, error) {
	var r PlaybookRun
	var steps []byte
	err := s.pool.QueryRow(ctx, `
SELECT id, coalesce(playbook_id,''), name, steps, target_desc, agent_count, status,
       triggered_by, started_at, finished_at, requester_id
FROM playbook_runs WHERE id = $1`, id).
		Scan(&r.ID, &r.PlaybookID, &r.Name, &steps, &r.TargetDesc,
			&r.AgentCount, &r.Status, &r.TriggeredBy, &r.StartedAt, &r.FinishedAt, &r.RequesterID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		// Distinguished from "not found" deliberately: a connection reset
		// read as absence made a save audit itself as a create, and made a
		// playbook step report "no such playbook run" for what was a database
		// problem.
		return nil, fmt.Errorf("get playbook run: %w", err)
	}
	r.Steps = steps
	return &r, nil
}

// StartPlaybookStep records a step as running. Upsert rather than insert:
// a step re-entered after a server restart should overwrite its own stale
// "running" row rather than collide with it.
func (s *Store) StartPlaybookStep(ctx context.Context, r PlaybookStepResult) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO playbook_step_results (run_id, agent_id, hostname, step_index, step_name, kind, status, started_at)
VALUES ($1,$2,$3,$4,$5,$6,'running', now())
ON CONFLICT (run_id, agent_id, step_index) DO UPDATE SET
  step_name = EXCLUDED.step_name, kind = EXCLUDED.kind, status = 'running',
  detail = '', started_at = now(), finished_at = NULL`,
		r.RunID, r.AgentID, r.Hostname, r.StepIndex, r.StepName, r.Kind)
	if err != nil {
		return fmt.Errorf("start playbook step: %w", err)
	}
	return nil
}

func (s *Store) FinishPlaybookStep(ctx context.Context, runID, agentID string, index int, status, detail string) error {
	detail = storableText(detail)
	if len(detail) > 8000 {
		// Rune boundary: invalid UTF-8 is rejected by Postgres, and the
		// caller only logs the error — leaving the step "running" for ever
		// in the live view of a run that actually finished.
		cut := detail[:8000]
		for len(cut) > 0 && !utf8.ValidString(cut) {
			cut = cut[:len(cut)-1]
		}
		detail = cut + "\n… (truncated)"
	}
	_, err := s.pool.Exec(ctx, `
UPDATE playbook_step_results SET status = $4, detail = $5, finished_at = now()
WHERE run_id = $1 AND agent_id = $2 AND step_index = $3`, runID, agentID, index, status, detail)
	return err
}

// RecordSkippedPlaybookStep writes a step that never ran, with the reason.
// A skipped step has to be visible: "why did nobody get the reboot" is
// answered by the row saying the check before it failed, and not at all by
// its absence.
func (s *Store) RecordSkippedPlaybookStep(ctx context.Context, r PlaybookStepResult, reason string) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO playbook_step_results (run_id, agent_id, hostname, step_index, step_name, kind, status, detail, finished_at)
VALUES ($1,$2,$3,$4,$5,$6,'skipped',$7, now())
ON CONFLICT (run_id, agent_id, step_index) DO UPDATE SET
  status = 'skipped', detail = EXCLUDED.detail, finished_at = now()`,
		r.RunID, r.AgentID, r.Hostname, r.StepIndex, r.StepName, r.Kind, reason)
	return err
}

func (s *Store) ListPlaybookStepResults(ctx context.Context, runID string) ([]PlaybookStepResult, error) {
	rows, err := s.pool.Query(ctx, `
SELECT run_id, agent_id, hostname, step_index, step_name, kind, status, detail, started_at, finished_at
FROM playbook_step_results WHERE run_id = $1 ORDER BY lower(hostname), step_index`, runID)
	if err != nil {
		return nil, fmt.Errorf("list playbook step results: %w", err)
	}
	defer rows.Close()
	out := []PlaybookStepResult{}
	for rows.Next() {
		var r PlaybookStepResult
		if err := rows.Scan(&r.RunID, &r.AgentID, &r.Hostname, &r.StepIndex, &r.StepName,
			&r.Kind, &r.Status, &r.Detail, &r.StartedAt, &r.FinishedAt); err != nil {
			return nil, fmt.Errorf("scan playbook step result: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
