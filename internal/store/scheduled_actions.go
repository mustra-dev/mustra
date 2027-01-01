package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// A scheduled action runs a package on a cadence.
//
// Deliberately a schedule over a package rather than over a raw command:
// the package already carries per-OS commands, applicability, a timeout, an
// expiry and its parameters. A schedule that took a command string instead
// would be a second, worse way to define the same thing — and the one
// nobody audits.
type ScheduledAction struct {
	RevisionID   string            `json:"revision_id,omitempty"`
	FollowLatest bool              `json:"follow_latest"`
	ID           string            `json:"id"`
	Name         string            `json:"name" api:"required"`
	PackageID    string            `json:"package_id" api:"required"`
	Operation    string            `json:"operation"`
	Parameters   map[string]string `json:"parameters"`

	TargetOS    string `json:"target_os"`
	TargetSite  string `json:"target_site"`
	TargetAgent string `json:"target_agent"`
	// Hand-picked endpoints and computer groups. Groups are resolved each
	// time the schedule fires, so a machine that joins later is included.
	// Either one set means only these; both empty falls back to the
	// OS/site/agent filters above.
	AgentIDs []string `json:"agent_ids"`
	GroupIDs []string `json:"group_ids"`

	// The options a deployment from the Deploy window carries.
	AllowReboot     bool `json:"allow_reboot"`
	ForceRemove     bool `json:"force_remove"`
	ExpireSeconds   int  `json:"expire_seconds"`
	OverrideWindows bool `json:"override_windows"`
	// PlanID, when set, rolls each firing out ring by ring through that
	// deployment plan. A firing whose plan has been deleted, or whose last
	// rollout is still running or halted, is skipped rather than sent all at
	// once.
	PlanID string `json:"plan_id"`
	// NotifyMessageID is an end-user notification shown on each target as
	// the run starts; NotifyOnFinish raises a console notification when
	// the run's last job finishes.
	NotifyMessageID string `json:"notify_message_id"`
	NotifyOnFinish  bool   `json:"notify_on_finish"`
	// WakeMinutes, 0 (off) to 60, makes each firing wake the schedule's
	// offline targets with Wake-on-LAN first and deploy that many minutes
	// later. The wake is done with the schedule author's management rights
	// and needs endpoints.wake.
	WakeMinutes int `json:"wake_minutes"`
	// WakeStartedAt is set while a firing is in that wait.
	WakeStartedAt *time.Time `json:"wake_started_at,omitempty" api:"readonly"`

	Kind      string     `json:"kind"` // once | daily | weekly
	RunAt     *time.Time `json:"run_at,omitempty"`
	TimeOfDay string     `json:"time_of_day"`
	Weekday   *int       `json:"weekday,omitempty"`
	// Timezone is the IANA name of the zone time_of_day and weekday are in,
	// such as Europe/Berlin. A request with a time_of_day and no timezone
	// means UTC.
	Timezone string `json:"timezone"`

	Enabled   bool       `json:"enabled"`
	LastRunAt *time.Time `json:"last_run_at,omitempty" api:"readonly"`
	NextRunAt *time.Time `json:"next_run_at,omitempty" api:"readonly"`
	CreatedAt time.Time  `json:"created_at" api:"readonly"`
	// CreatedBy is the schedule's author: whoever saved it last. It fires
	// with their management rights.
	CreatedBy string `json:"created_by" api:"readonly"`
}

const scheduledActionColumns = `id, name, package_id, operation, parameters,
       target_os, target_site, target_agent, kind, run_at, time_of_day, weekday,
       enabled, last_run_at, next_run_at, created_at, created_by, revision_id, follow_latest,
       agent_ids, group_ids, allow_reboot, force_remove, expire_seconds, override_windows,
       notify_message_id, notify_on_finish, plan_id, wake_minutes, wake_started_at, timezone`

func scanScheduledAction(row pgx.Row) (*ScheduledAction, error) {
	var a ScheduledAction
	var params []byte
	if err := row.Scan(&a.ID, &a.Name, &a.PackageID, &a.Operation, &params,
		&a.TargetOS, &a.TargetSite, &a.TargetAgent, &a.Kind, &a.RunAt,
		&a.TimeOfDay, &a.Weekday, &a.Enabled, &a.LastRunAt, &a.NextRunAt,
		&a.CreatedAt, &a.CreatedBy, &a.RevisionID, &a.FollowLatest,
		&a.AgentIDs, &a.GroupIDs, &a.AllowReboot, &a.ForceRemove, &a.ExpireSeconds,
		&a.OverrideWindows, &a.NotifyMessageID, &a.NotifyOnFinish, &a.PlanID,
		&a.WakeMinutes, &a.WakeStartedAt, &a.Timezone); err != nil {
		return nil, err
	}
	_ = json.Unmarshal(params, &a.Parameters)
	if a.Parameters == nil {
		a.Parameters = map[string]string{}
	}
	return &a, nil
}

func (s *Store) ListScheduledActions(ctx context.Context) ([]ScheduledAction, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+scheduledActionColumns+` FROM scheduled_actions ORDER BY lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list scheduled actions: %w", err)
	}
	defer rows.Close()
	var out []ScheduledAction
	for rows.Next() {
		a, err := scanScheduledAction(rows)
		if err != nil {
			return nil, fmt.Errorf("scan scheduled action: %w", err)
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

func (s *Store) GetScheduledAction(ctx context.Context, id string) (*ScheduledAction, error) {
	a, err := scanScheduledAction(s.pool.QueryRow(ctx,
		`SELECT `+scheduledActionColumns+` FROM scheduled_actions WHERE id = $1`, id))
	if err != nil {
		if err == pgx.ErrNoRows {
			return nil, nil
		}
		return nil, fmt.Errorf("get scheduled action: %w", err)
	}
	return a, nil
}

// inWakeWait is the condition, in an upsert of table t, that the stored row
// is waiting for the endpoints a firing woke and the save changes neither its
// cadence nor that it is enabled. kind is the column with the cadence's kind.
// Such a save must not move the due time: a firing waits up to an hour, and
// correcting the name meanwhile would lose it until the next day.
func inWakeWait(t, kind, sameCadence string) string {
	return t + `.wake_started_at >= ` + t + `.next_run_at AND ` + t + `.enabled AND EXCLUDED.enabled
    AND ` + t + `.` + kind + ` = EXCLUDED.` + kind + ` AND ` + sameCadence + `
    AND (EXCLUDED.` + kind + ` <> 'weekly' OR ` + t + `.weekday IS NOT DISTINCT FROM EXCLUDED.weekday)`
}

func (s *Store) UpsertScheduledAction(ctx context.Context, a ScheduledAction) (*ScheduledAction, error) {
	params, err := json.Marshal(a.Parameters)
	if err != nil {
		return nil, fmt.Errorf("encode scheduled action parameters: %w", err)
	}
	waiting := inWakeWait("scheduled_actions", "kind", `CASE EXCLUDED.kind
      WHEN 'once' THEN scheduled_actions.run_at IS NOT DISTINCT FROM EXCLUDED.run_at
      ELSE scheduled_actions.time_of_day = EXCLUDED.time_of_day AND scheduled_actions.timezone = EXCLUDED.timezone END`)
	q := `
INSERT INTO scheduled_actions (id, name, package_id, operation, parameters,
                               target_os, target_site, target_agent, kind, run_at,
                               time_of_day, weekday, enabled, next_run_at, created_by, revision_id, follow_latest,
                               agent_ids, group_ids, allow_reboot, force_remove, expire_seconds,
                               override_windows, notify_message_id, notify_on_finish, plan_id, wake_minutes, timezone)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28)
ON CONFLICT (id) DO UPDATE SET
  name = EXCLUDED.name, package_id = EXCLUDED.package_id,
  operation = EXCLUDED.operation, parameters = EXCLUDED.parameters,
  target_os = EXCLUDED.target_os, target_site = EXCLUDED.target_site,
  target_agent = EXCLUDED.target_agent, kind = EXCLUDED.kind,
  run_at = EXCLUDED.run_at, time_of_day = EXCLUDED.time_of_day,
  weekday = EXCLUDED.weekday, timezone = EXCLUDED.timezone, enabled = EXCLUDED.enabled,
  next_run_at = CASE WHEN ` + waiting + ` THEN scheduled_actions.next_run_at ELSE EXCLUDED.next_run_at END,
  wake_started_at = CASE WHEN ` + waiting + ` THEN scheduled_actions.wake_started_at END,
  wake_minutes = EXCLUDED.wake_minutes, revision_id=EXCLUDED.revision_id, follow_latest=EXCLUDED.follow_latest,
  agent_ids = EXCLUDED.agent_ids, group_ids = EXCLUDED.group_ids,
  allow_reboot = EXCLUDED.allow_reboot, force_remove = EXCLUDED.force_remove,
  expire_seconds = EXCLUDED.expire_seconds, override_windows = EXCLUDED.override_windows,
  notify_message_id = EXCLUDED.notify_message_id, notify_on_finish = EXCLUDED.notify_on_finish,
  plan_id = EXCLUDED.plan_id, created_by = EXCLUDED.created_by
RETURNING ` + scheduledActionColumns
	out, err := scanScheduledAction(s.pool.QueryRow(ctx, q,
		a.ID, a.Name, a.PackageID, a.Operation, params,
		a.TargetOS, a.TargetSite, a.TargetAgent, a.Kind, a.RunAt,
		a.TimeOfDay, a.Weekday, a.Enabled, a.NextRunAt, a.CreatedBy, a.RevisionID, a.FollowLatest,
		nonNilStrings(a.AgentIDs), nonNilStrings(a.GroupIDs), a.AllowReboot, a.ForceRemove, a.ExpireSeconds,
		a.OverrideWindows, a.NotifyMessageID, a.NotifyOnFinish, a.PlanID, a.WakeMinutes, orUTC(a.Timezone)))
	if err != nil {
		return nil, fmt.Errorf("upsert scheduled action: %w", err)
	}
	return out, nil
}

func (s *Store) DeleteScheduledAction(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM scheduled_actions WHERE id = $1`, id); err != nil {
		return fmt.Errorf("delete scheduled action: %w", err)
	}
	return nil
}

// DueScheduledActions returns enabled schedules whose next run has arrived.
func (s *Store) DueScheduledActions(ctx context.Context, now time.Time) ([]ScheduledAction, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+scheduledActionColumns+`
FROM scheduled_actions
WHERE enabled AND next_run_at IS NOT NULL AND next_run_at <= $1
ORDER BY next_run_at`, now)
	if err != nil {
		return nil, fmt.Errorf("due scheduled actions: %w", err)
	}
	defer rows.Close()
	var out []ScheduledAction
	for rows.Next() {
		a, err := scanScheduledAction(rows)
		if err != nil {
			return nil, fmt.Errorf("scan due scheduled action: %w", err)
		}
		out = append(out, *a)
	}
	return out, rows.Err()
}

// MarkScheduledActionRun books the firing that was due at firedFor and sets
// the next one. A "once" schedule gets a nil next run and is disabled, so it
// cannot fire twice if the server restarts between the deployment and this
// write. It reports false, changing nothing, when that firing is no longer
// due: the schedule was edited, paused or deleted since it was read, and what
// it was then must not be sent.
func (s *Store) MarkScheduledActionRun(ctx context.Context, id string, firedFor *time.Time, ranAt time.Time, next *time.Time) (bool, error) {
	const q = `
UPDATE scheduled_actions
SET last_run_at = $2, next_run_at = $3::timestamptz, wake_started_at = NULL, enabled = $3::timestamptz IS NOT NULL
WHERE id = $1 AND enabled AND next_run_at = $4::timestamptz`
	tag, err := s.pool.Exec(ctx, q, id, ranAt, next, firedFor)
	if err != nil {
		return false, fmt.Errorf("mark scheduled action run: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// SetScheduledActionWakeStarted marks the firing due at firedFor as waiting
// for the endpoints it woke. It reports false when that firing is no longer
// due.
func (s *Store) SetScheduledActionWakeStarted(ctx context.Context, id string, firedFor *time.Time, at time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE scheduled_actions SET wake_started_at = $2
WHERE id = $1 AND enabled AND next_run_at = $3::timestamptz`, id, at, firedFor)
	if err != nil {
		return false, fmt.Errorf("set scheduled action wake start: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// nonNilStrings keeps a NOT NULL TEXT[] column from receiving SQL NULL for
// an unset slice.
func nonNilStrings(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}
