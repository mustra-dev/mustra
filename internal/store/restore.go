package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/maintenance"
	"github.com/mustra-dev/mustra/internal/mdm"
)

// SettingRestored marks a database that a restore has just filled. The
// restore writes it in its own transaction and SettleRestore takes it out.
const SettingRestored = "backup.restored_at"

// RestoreSettlement is what SettleRestore stopped, by kind.
type RestoreSettlement struct {
	OneTime    int64
	Recurring  int64
	Waiting    int64
	DeployJobs int64
	Rollouts   int64
	MDM        int64
	Installs   int64
}

// Total is how many things were stopped or moved.
func (r RestoreSettlement) Total() int64 {
	return r.OneTime + r.Recurring + r.Waiting + r.DeployJobs + r.Rollouts + r.MDM + r.Installs
}

// SettleRestore stops the work a restored database still has outstanding,
// once per restore; nil when there was none. The backup is a picture of the
// past: a schedule that has fired since, a command a Mac has carried out and
// a machine that has been installed all read as still to be done, and doing
// them again would patch, erase or reinstall endpoints nobody asked for.
//
// It runs after the schema is applied, because the backup may be from an
// older release, and before anything that sends commands starts.
func (s *Store) SettleRestore(ctx context.Context) (*RestoreSettlement, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("settle restore: %w", err)
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `DELETE FROM settings WHERE key = $1`, SettingRestored)
	if err != nil {
		return nil, fmt.Errorf("settle restore: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil, nil
	}
	const why = "This was outstanding when the backup was taken and may have been done since, so the restore stopped it. Start it again if it is still needed."
	var out RestoreSettlement
	steps := []struct {
		count *int64
		sql   string
		args  []any
	}{
		// A playbook or report is also run by hand, so only its date goes.
		{&out.OneTime, `UPDATE scheduled_actions SET enabled = false, wake_started_at = NULL WHERE enabled AND kind = 'once' AND next_run_at <= now()`, nil},
		{&out.OneTime, `UPDATE patch_schedules SET enabled = false, wake_started_at = NULL WHERE enabled AND kind = 'once' AND next_run_at <= now()`, nil},
		{&out.OneTime, `UPDATE yara_schedules SET enabled = false WHERE enabled AND kind = 'once' AND next_run_at <= now()`, nil},
		{&out.OneTime, `UPDATE playbooks SET next_run_at = NULL, wake_started_at = NULL WHERE schedule_kind = 'once' AND next_run_at <= now()`, nil},
		{&out.OneTime, `UPDATE reports SET next_run_at = NULL WHERE schedule_kind = 'once' AND next_run_at <= now()`, nil},

		{&out.Recurring, `UPDATE scheduled_actions SET wake_started_at = NULL, next_run_at = ` + nextOccurrence("kind"), nil},
		{&out.Recurring, `UPDATE patch_schedules SET wake_started_at = NULL, next_run_at = ` + nextOccurrence("kind"), nil},
		{&out.Recurring, `UPDATE yara_schedules SET next_run_at = ` + nextOccurrence("kind"), nil},
		{&out.Recurring, `UPDATE playbooks SET wake_started_at = NULL, next_run_at = ` + nextOccurrence("schedule_kind"), nil},
		{&out.Recurring, `UPDATE reports SET next_run_at = ` + nextOccurrence("schedule_kind"), nil},

		{&out.DeployJobs, `WITH j AS (UPDATE deploy_jobs SET status = 'cancelled', detail = $1, updated_at = now() WHERE status = 'queued' RETURNING id),
a AS (UPDATE agent_actions SET status = 'cancelled', detail = $1, finished_at = now() WHERE finished_at IS NULL AND id IN (SELECT id FROM j))
SELECT 1 FROM j`, []any{why}},
		{&out.Waiting, `UPDATE agent_actions SET status = 'cancelled', detail = $1, finished_at = now() WHERE status = 'waiting'`, []any{why}},
		// Its later rings are held until somebody resumes it.
		{&out.Rollouts, `UPDATE ring_rollouts SET status = 'halted', version = version + 1, updated_at = now(),
	halt_reason = 'the server was restored from a backup taken during this rollout: check how far it got before resuming it' WHERE status = 'running'`, nil},
		// DeclarativeManagement only has the Mac fetch what is declared now.
		{&out.MDM, `UPDATE mdm_commands SET state = 'cancelled', finished_at = now(), updated_at = now()
WHERE state IN ('queued','sent','not_now') AND request_type <> $1`, []any{mdm.CmdDeclarativeManagement}},
		{&out.Installs, `UPDATE provisioning_machines SET install_next_boot = false, updated_at = now() WHERE install_next_boot`, nil},
	}
	// Before the steps, which move a schedule by whole days of 24 hours.
	if out.Recurring, err = moveZonedSchedules(ctx, tx); err != nil {
		return nil, fmt.Errorf("settle restore: %w", err)
	}
	for _, st := range steps {
		n, err := execCount(ctx, tx, st.sql, st.args...)
		if err != nil {
			return nil, fmt.Errorf("settle restore: %w", err)
		}
		*st.count += n
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("settle restore: %w", err)
	}
	return &out, nil
}

func execCount(ctx context.Context, tx pgx.Tx, sql string, args ...any) (int64, error) {
	tag, err := tx.Exec(ctx, sql, args...)
	return tag.RowsAffected(), err
}

// nextOccurrence moves an overdue daily or weekly schedule to its first
// time in the future. It is for schedules in UTC, where a day is 24 hours;
// moveZonedSchedules sees to the others.
func nextOccurrence(kind string) string {
	period := `(CASE ` + kind + ` WHEN 'weekly' THEN 604800 ELSE 86400 END)`
	return `next_run_at + make_interval(secs => ` + period + ` * (floor(extract(epoch FROM now() - next_run_at) / ` + period + `) + 1))
WHERE ` + kind + ` IN ('daily','weekly') AND next_run_at <= now()`
}

// moveZonedSchedules is nextOccurrence for the schedules in a time zone of
// their own, whose days can have 23 or 25 hours.
func moveZonedSchedules(ctx context.Context, tx pgx.Tx) (int64, error) {
	type schedule struct {
		ID, Kind, TimeOfDay string
		Weekday             *int
		Timezone            string
	}
	var moved int64
	now := time.Now()
	for _, t := range []struct{ table, kind, also string }{
		{"scheduled_actions", "kind", "wake_started_at = NULL, "},
		{"patch_schedules", "kind", "wake_started_at = NULL, "},
		{"playbooks", "schedule_kind", "wake_started_at = NULL, "},
		{"reports", "schedule_kind", ""},
		{"yara_schedules", "kind", ""},
	} {
		rows, err := tx.Query(ctx, `SELECT id, `+t.kind+`, time_of_day, weekday, timezone FROM `+t.table+`
WHERE timezone <> 'UTC' AND `+t.kind+` IN ('daily','weekly') AND next_run_at <= now()`)
		if err != nil {
			return 0, err
		}
		due, err := pgx.CollectRows(rows, pgx.RowToStructByPos[schedule])
		if err != nil {
			return 0, err
		}
		for _, d := range due {
			next, err := maintenance.NextRun(d.Kind, d.TimeOfDay, d.Weekday, d.Timezone, now)
			if err != nil {
				continue // the steps after this move it by whole days
			}
			n, err := execCount(ctx, tx, `UPDATE `+t.table+` SET `+t.also+`next_run_at = $2 WHERE id = $1`, d.ID, next)
			if err != nil {
				return 0, err
			}
			moved += n
		}
	}
	return moved, nil
}
