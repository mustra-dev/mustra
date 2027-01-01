package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// PatchSchedule is one scheduled or recurring patch-deployment job — see
// schema.sql for the field semantics.
type PatchSchedule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	TargetOS    string `json:"target_os"`
	TargetSite  string `json:"target_site"`
	TargetAgent string `json:"target_agent"`
	// TargetVulnID, when set, means this schedule came from a Risk &
	// Compliance CVE's "Schedule" button — resolved at fire time to
	// whichever online agents currently carry this vuln_id, instead of a
	// frozen host list. Mutually exclusive with TargetOS/TargetSite/
	// TargetAgent in practice (the UI only ever sets one kind of target).
	TargetVulnID string `json:"target_vuln_id"`
	// TargetAgents freezes the schedule to a named set of endpoints
	// ("Specific endpoints" in the console). Like every other target it is
	// resolved at fire time against the online fleet, so a machine that is
	// off that night is skipped rather than failing the run. Empty means
	// the fields above decide.
	TargetAgents []string   `json:"target_agents"`
	Kind         string     `json:"kind"` // "once" | "daily" | "weekly"
	RunAt        *time.Time `json:"run_at"`
	TimeOfDay    string     `json:"time_of_day"` // "HH:MM" in Timezone
	Weekday      *int       `json:"weekday"`     // 0 (Sunday) - 6
	// Timezone is the IANA name of the zone TimeOfDay and Weekday are in.
	Timezone  string     `json:"timezone"`
	Enabled   bool       `json:"enabled"`
	LastRunAt *time.Time `json:"last_run_at"`
	NextRunAt *time.Time `json:"next_run_at"`
	CreatedAt time.Time  `json:"created_at"`
	CreatedBy string     `json:"created_by"`
	// PlanID, when set, rolls each firing out ring by ring through that
	// deployment plan instead of patching every target at once.
	PlanID string `json:"plan_id"`
	// RestartMode is "" (do not restart), "if_required" or "always", after
	// RestartWarnMinutes of warning, as for a Deploy now.
	RestartMode        string `json:"restart_mode"`
	RestartWarnMinutes int    `json:"restart_warn_minutes"`
	// OverrideWindows patches endpoints whose maintenance windows are
	// closed, for as long as the schedule's author may do that.
	OverrideWindows bool `json:"override_windows"`
	// WakeMinutes, when above zero, makes each firing wake the schedule's
	// offline targets first and patch that many minutes later.
	// WakeStartedAt is set while a firing is in that wait.
	WakeMinutes   int        `json:"wake_minutes"`
	WakeStartedAt *time.Time `json:"wake_started_at"`
	// HeldRunID is the run whose failed health check holds this schedule
	// back, "" when none does. A held schedule skips its firings until
	// that run is released (POST /api/patches/deployments/{id}/release).
	HeldRunID  string `json:"held_run_id,omitempty"`
	HeldReason string `json:"held_reason,omitempty"`
}

const patchScheduleColumns = `id, name, target_os, target_site, target_agent, target_agents, target_vuln_id, kind, run_at, time_of_day, weekday, enabled, last_run_at, next_run_at, created_at, created_by, plan_id, wake_minutes, wake_started_at, held_run_id, held_reason, restart_mode, restart_warn_minutes, override_windows, timezone`

func scanPatchSchedule(row pgx.Row) (*PatchSchedule, error) {
	var s PatchSchedule
	if err := row.Scan(&s.ID, &s.Name, &s.TargetOS, &s.TargetSite, &s.TargetAgent, &s.TargetAgents, &s.TargetVulnID, &s.Kind, &s.RunAt, &s.TimeOfDay, &s.Weekday, &s.Enabled, &s.LastRunAt, &s.NextRunAt, &s.CreatedAt, &s.CreatedBy, &s.PlanID, &s.WakeMinutes, &s.WakeStartedAt, &s.HeldRunID, &s.HeldReason, &s.RestartMode, &s.RestartWarnMinutes, &s.OverrideWindows, &s.Timezone); err != nil {
		return nil, err
	}
	if s.TargetAgents == nil {
		s.TargetAgents = []string{}
	}
	return &s, nil
}

// CreatePatchSchedule inserts a schedule. nextRunAt should already be
// computed by the caller (see server/patch_scheduler.go's computeNextRun)
// so the store layer doesn't need to know timezone/cadence rules.
func (s *Store) CreatePatchSchedule(ctx context.Context, sched PatchSchedule) (*PatchSchedule, error) {
	// target_agents is NOT NULL: a nil slice would be encoded as NULL.
	if sched.TargetAgents == nil {
		sched.TargetAgents = []string{}
	}
	const q = `
INSERT INTO patch_schedules (id, name, target_os, target_site, target_agent, target_agents, target_vuln_id, kind, run_at, time_of_day, weekday, enabled, next_run_at, created_by, plan_id, wake_minutes, restart_mode, restart_warn_minutes, override_windows, timezone)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
RETURNING ` + patchScheduleColumns
	row := s.pool.QueryRow(ctx, q, sched.ID, sched.Name, sched.TargetOS, sched.TargetSite, sched.TargetAgent,
		sched.TargetAgents, sched.TargetVulnID,
		sched.Kind, sched.RunAt, sched.TimeOfDay, sched.Weekday, sched.Enabled, sched.NextRunAt, sched.CreatedBy, sched.PlanID, sched.WakeMinutes,
		sched.RestartMode, sched.RestartWarnMinutes, sched.OverrideWindows, orUTC(sched.Timezone))
	out, err := scanPatchSchedule(row)
	if err != nil {
		return nil, fmt.Errorf("create patch schedule: %w", err)
	}
	return out, nil
}

// UpdatePatchSchedule replaces what a schedule does and when, and its
// author, and returns nil when there is no such schedule. What an edit does
// not decide stays: a hold after a failed health check, the last run, and
// whether the schedule is paused. sched.NextRunAt is the next firing if the
// cadence is a new one.
//
// An unchanged cadence keeps next_run_at, and a wake already under way:
// computed again from now, a firing that is due this minute would silently
// move to tomorrow because somebody corrected the name.
//
// A one-time schedule is disabled by having run. Given a time still to come
// it is armed again, which is the only reason to edit one.
func (s *Store) UpdatePatchSchedule(ctx context.Context, sched PatchSchedule) (*PatchSchedule, error) {
	if sched.TargetAgents == nil {
		sched.TargetAgents = []string{}
	}
	const q = `
WITH old AS (
  SELECT id,
    enabled OR COALESCE(kind = 'once' AND last_run_at >= run_at AND $12::timestamptz > now(), false) AS armed,
    enabled AND kind = $8 AND time_of_day = $10 AND weekday IS NOT DISTINCT FROM $11::integer
      AND (kind = 'once' OR timezone = $19) AND run_at IS NOT DISTINCT FROM $9::timestamptz AS same_cadence
  FROM patch_schedules WHERE id = $1 FOR UPDATE
)
UPDATE patch_schedules p SET name = $2, target_os = $3, target_site = $4, target_agent = $5, target_agents = $6,
  target_vuln_id = $7, kind = $8, run_at = $9, time_of_day = $10, weekday = $11, enabled = old.armed,
  next_run_at = CASE WHEN old.same_cadence THEN p.next_run_at WHEN old.armed THEN $12::timestamptz END,
  wake_started_at = CASE WHEN old.same_cadence THEN p.wake_started_at END,
  created_by = $13, plan_id = $14, wake_minutes = $15, restart_mode = $16, restart_warn_minutes = $17, override_windows = $18, timezone = $19
FROM old WHERE p.id = old.id
RETURNING `
	row := s.pool.QueryRow(ctx, q+qualified("p", patchScheduleColumns), sched.ID, sched.Name, sched.TargetOS, sched.TargetSite, sched.TargetAgent,
		sched.TargetAgents, sched.TargetVulnID, sched.Kind, sched.RunAt, sched.TimeOfDay, sched.Weekday, sched.NextRunAt,
		sched.CreatedBy, sched.PlanID, sched.WakeMinutes, sched.RestartMode, sched.RestartWarnMinutes, sched.OverrideWindows, orUTC(sched.Timezone))
	out, err := scanPatchSchedule(row)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("update patch schedule: %w", err)
	}
	return out, nil
}

// orUTC is the zone a schedule is stored with.
func orUTC(zone string) string {
	if zone == "" {
		return "UTC"
	}
	return zone
}

// qualified prefixes each of a comma-separated list of columns with a table
// alias, for a statement in which their bare names are ambiguous.
func qualified(alias, columns string) string {
	return alias + "." + strings.ReplaceAll(columns, ", ", ", "+alias+".")
}

func (s *Store) ListPatchSchedules(ctx context.Context) ([]PatchSchedule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+patchScheduleColumns+` FROM patch_schedules ORDER BY created_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list patch schedules: %w", err)
	}
	defer rows.Close()
	out := []PatchSchedule{}
	for rows.Next() {
		sc, err := scanPatchSchedule(rows)
		if err != nil {
			return nil, fmt.Errorf("scan patch schedule: %w", err)
		}
		out = append(out, *sc)
	}
	return out, rows.Err()
}

// DuePatchSchedules returns every enabled schedule whose next_run_at has
// arrived — what the scheduler loop polls for, once a minute.
func (s *Store) DuePatchSchedules(ctx context.Context, now time.Time) ([]PatchSchedule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+patchScheduleColumns+` FROM patch_schedules WHERE enabled AND next_run_at IS NOT NULL AND next_run_at <= $1`, now)
	if err != nil {
		return nil, fmt.Errorf("due patch schedules: %w", err)
	}
	defer rows.Close()
	var out []PatchSchedule
	for rows.Next() {
		sc, err := scanPatchSchedule(rows)
		if err != nil {
			return nil, fmt.Errorf("scan patch schedule: %w", err)
		}
		out = append(out, *sc)
	}
	return out, rows.Err()
}

// GetPatchSchedule reads one schedule, or (nil, nil) when there is no such
// row — a genuine database error is returned rather than folded into "not
// found", which is a distinction the enable path depends on.
func (s *Store) GetPatchSchedule(ctx context.Context, id string) (*PatchSchedule, error) {
	all, err := s.ListPatchSchedules(ctx)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id {
			return &all[i], nil
		}
	}
	return nil, nil
}

// SetPatchScheduleEnabled flips the flag and sets the next fire time with
// it.
//
// Enabling used to touch nothing else, and next_run_at is what the
// scheduler selects on: `enabled AND next_run_at <= now`. So a daily 03:00
// schedule paused on Monday for a change freeze kept Tuesday 03:00 in that
// column, and re-enabling it on Friday afternoon fired apply_patches at
// every matching endpoint within the minute — mid-workday, with nobody
// having asked for it.
//
// The inverse was just as bad: a fired "once" schedule has next_run_at
// NULL, so re-enabling it showed an enabled schedule in the console that
// the scheduler's IS NOT NULL clause could never select. It looked armed
// and was inert.
//
// nextRunAt nil means "leave it unset", which is correct when disabling and
// when a "once" schedule has already run.
func (s *Store) SetPatchScheduleEnabled(ctx context.Context, id string, enabled bool, nextRunAt *time.Time) error {
	_, err := s.pool.Exec(ctx,
		`UPDATE patch_schedules SET enabled = $2, next_run_at = $3, wake_started_at = NULL WHERE id = $1`,
		id, enabled, nextRunAt)
	if err != nil {
		return fmt.Errorf("set patch schedule enabled: %w", err)
	}
	return nil
}

func (s *Store) DeletePatchSchedule(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM patch_schedules WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete patch schedule: %w", err)
	}
	return nil
}

// MarkPatchScheduleRun records that a schedule just fired: last_run_at is
// set to now, next_run_at advances to the caller-computed next occurrence
// (nil for a 'once' schedule, which also gets disabled — it has nothing
// left to do). firedFor is the next_run_at that came due: sending a run can
// take minutes, and a schedule edited meanwhile keeps the time it was given
// rather than the one its old cadence works out to.
func (s *Store) MarkPatchScheduleRun(ctx context.Context, id string, firedFor *time.Time, ranAt time.Time, nextRunAt *time.Time) error {
	const q = `UPDATE patch_schedules SET last_run_at = $2, wake_started_at = NULL,
  next_run_at = CASE WHEN next_run_at IS NOT DISTINCT FROM $4::timestamptz THEN $3::timestamptz ELSE next_run_at END,
  enabled = (enabled AND ($3::timestamptz IS NOT NULL OR next_run_at IS DISTINCT FROM $4::timestamptz))
WHERE id = $1`
	if _, err := s.pool.Exec(ctx, q, id, ranAt, nextRunAt, firedFor); err != nil {
		return fmt.Errorf("mark patch schedule run: %w", err)
	}
	return nil
}

// BookPatchScheduleRun is MarkPatchScheduleRun for before the run is sent,
// so that a server stopped midway does not find it due again. It reports
// false, changing nothing, when that firing is no longer due: the schedule
// was edited, paused or deleted since it was read, and what it was then must
// not be sent.
func (s *Store) BookPatchScheduleRun(ctx context.Context, id string, firedFor *time.Time, ranAt time.Time, nextRunAt *time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE patch_schedules SET last_run_at = $2, wake_started_at = NULL,
  next_run_at = $3::timestamptz, enabled = $3::timestamptz IS NOT NULL
WHERE id = $1 AND enabled AND next_run_at = $4::timestamptz`, id, ranAt, nextRunAt, firedFor)
	if err != nil {
		return false, fmt.Errorf("book patch schedule run: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// SkipHeldPatchSchedule moves a held schedule on to its next firing
// without recording a run. A one-time schedule has none (nil) and is
// switched off: left on, it would look armed and never fire. As in
// MarkPatchScheduleRun, firedFor is the next_run_at that came due.
func (s *Store) SkipHeldPatchSchedule(ctx context.Context, id string, firedFor, nextRunAt *time.Time) error {
	if _, err := s.pool.Exec(ctx, `UPDATE patch_schedules SET next_run_at = $2, wake_started_at = NULL,
  enabled = enabled AND $2::timestamptz IS NOT NULL
WHERE id = $1 AND next_run_at IS NOT DISTINCT FROM $3::timestamptz`, id, nextRunAt, firedFor); err != nil {
		return fmt.Errorf("skip held patch schedule: %w", err)
	}
	return nil
}

// PatchJobRun is one deployment, scheduled or ad hoc: a single identified
// event that targeted some set of devices. Every way of applying patches —
// a schedule firing, a bulk deploy, a one-off apply to a single device, a
// Self Service install — creates one, so the Deployments view and the
// Patches tab's history can show them all with an ID that leads to who ran
// it and what happened per device.
type PatchJobRun struct {
	ID           string    `json:"id"`
	ScheduleID   string    `json:"schedule_id,omitempty"`
	ScheduleName string    `json:"schedule_name"`
	TargetDesc   string    `json:"target_desc"`
	AgentCount   int       `json:"agent_count"`
	TriggeredBy  string    `json:"triggered_by"`
	StartedAt    time.Time `json:"started_at"`
	// OpenSince is when the latest of the run's unfinished jobs began, nil
	// when none is open.
	OpenSince *time.Time `json:"-"`
	// NotifyOnFinish asks for one console notification when the run's last
	// job reaches a final state (ClaimFinishedRun).
	NotifyOnFinish bool `json:"notify_on_finish,omitempty"`
}

// runOpenSince is PatchJobRun.OpenSince of the run r. The index on run_id
// leaves out the empty ones, and Postgres uses it only for a query that says
// so itself: without that, each run listed reads every action there ever was.
const runOpenSince = `(SELECT max(a.started_at) FROM agent_actions a WHERE a.run_id = r.id AND a.run_id <> '' AND a.finished_at IS NULL)`

// GetPatchJobRun loads one deployment by ID. Returns nil when there is no
// such run.
func (s *Store) GetPatchJobRun(ctx context.Context, id string) (*PatchJobRun, error) {
	var r PatchJobRun
	err := s.pool.QueryRow(ctx, `
SELECT id, coalesce(schedule_id, ''), schedule_name, target_desc, agent_count, triggered_by, started_at, `+runOpenSince+`
FROM patch_job_runs r WHERE id = $1`, id).Scan(&r.ID, &r.ScheduleID, &r.ScheduleName,
		&r.TargetDesc, &r.AgentCount, &r.TriggeredBy, &r.StartedAt, &r.OpenSince)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get patch job run: %w", err)
	}
	return &r, nil
}

func (s *Store) RecordPatchJobRun(ctx context.Context, run PatchJobRun) error {
	const q = `
INSERT INTO patch_job_runs (id, schedule_id, schedule_name, target_desc, agent_count, triggered_by, notify_on_finish)
VALUES ($1, NULLIF($2, ''), $3, $4, $5, $6, $7)`
	if _, err := s.pool.Exec(ctx, q, run.ID, run.ScheduleID, run.ScheduleName, run.TargetDesc, run.AgentCount, run.TriggeredBy, run.NotifyOnFinish); err != nil {
		return fmt.Errorf("record patch job run: %w", err)
	}
	return nil
}

// DeleteEmptyRun removes a run that was recorded and then could not be
// started. One that has anything on record for an endpoint stays.
func (s *Store) DeleteEmptyRun(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM patch_job_runs WHERE id = $1
  AND NOT EXISTS (SELECT 1 FROM agent_actions WHERE run_id = $1)
  AND NOT EXISTS (SELECT 1 FROM deploy_jobs WHERE run_id = $1)
  AND NOT EXISTS (SELECT 1 FROM ring_rollouts WHERE kind = 'software' AND params->>'run_id' = $1)`, id); err != nil {
		return fmt.Errorf("delete empty run: %w", err)
	}
	return nil
}

func (s *Store) ListPatchJobRuns(ctx context.Context, limit int) ([]PatchJobRun, error) {
	return s.ListPatchJobRunsSince(ctx, time.Time{}, limit)
}

// ListPatchJobRunsSince is the runs started at since or later; see
// historyWindow for which ones when there are more than limit.
func (s *Store) ListPatchJobRunsSince(ctx context.Context, since time.Time, limit int) ([]PatchJobRun, error) {
	window, args := historyWindow("started_at", since, limit)
	rows, err := s.pool.Query(ctx, `
SELECT id, coalesce(schedule_id, ''), schedule_name, target_desc, agent_count, triggered_by, started_at, `+runOpenSince+`
FROM (SELECT * FROM patch_job_runs `+window+`) r ORDER BY started_at DESC`, args...)
	if err != nil {
		return nil, fmt.Errorf("list patch job runs: %w", err)
	}
	defer rows.Close()
	var out []PatchJobRun
	for rows.Next() {
		var r PatchJobRun
		if err := rows.Scan(&r.ID, &r.ScheduleID, &r.ScheduleName, &r.TargetDesc, &r.AgentCount, &r.TriggeredBy, &r.StartedAt, &r.OpenSince); err != nil {
			return nil, fmt.Errorf("scan patch job run: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListDeploymentRuns is the newest limit runs, and the older ones somebody
// still has to see: a software rollout that is running or halted, and a run
// with jobs waiting for a maintenance window. Newest first, with how many runs
// are recorded in all.
func (s *Store) ListDeploymentRuns(ctx context.Context, limit int) ([]PatchJobRun, int, error) {
	rows, err := s.pool.Query(ctx, `
SELECT id, coalesce(schedule_id, ''), schedule_name, target_desc, agent_count, triggered_by, started_at, `+runOpenSince+`,
  (SELECT count(*) FROM patch_job_runs)
FROM patch_job_runs r
WHERE id IN (SELECT id FROM patch_job_runs ORDER BY started_at DESC LIMIT $1)
   OR id IN (SELECT params->>'run_id' FROM ring_rollouts WHERE kind = 'software' AND status IN ('running','halted'))
   OR id IN (SELECT run_id FROM agent_actions WHERE status = 'waiting')
ORDER BY started_at DESC`, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("list deployment runs: %w", err)
	}
	defer rows.Close()
	var out []PatchJobRun
	total := 0
	for rows.Next() {
		var r PatchJobRun
		if err := rows.Scan(&r.ID, &r.ScheduleID, &r.ScheduleName, &r.TargetDesc, &r.AgentCount, &r.TriggeredBy, &r.StartedAt, &r.OpenSince, &total); err != nil {
			return nil, 0, fmt.Errorf("scan deployment run: %w", err)
		}
		out = append(out, r)
	}
	return out, total, rows.Err()
}

// SetPatchScheduleWakeStarted marks a firing as waiting for its wakes
// (at set) or clears the mark (nil).
func (s *Store) SetPatchScheduleWakeStarted(ctx context.Context, id string, at *time.Time) error {
	if _, err := s.pool.Exec(ctx, `UPDATE patch_schedules SET wake_started_at = $2 WHERE id = $1`, id, at); err != nil {
		return fmt.Errorf("set patch schedule wake start: %w", err)
	}
	return nil
}
