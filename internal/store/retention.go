package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// PruneDeviceReplacements deletes replacement jobs that finished before a
// time. A job still running is kept whatever its age.
func (s *Store) PruneDeviceReplacements(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM device_replacements WHERE finished_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("prune device replacements: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PruneProvisioningInstalls deletes install records nothing has touched
// since a time, except each machine's newest: it says how the machine was
// last installed.
func (s *Store) PruneProvisioningInstalls(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM provisioning_installs i WHERE i.updated_at < $1
		AND EXISTS (SELECT 1 FROM provisioning_installs n WHERE n.machine_id = i.machine_id
			AND (n.created_at, n.id) > (i.created_at, i.id))`, before)
	if err != nil {
		return 0, fmt.Errorf("prune provisioning installs: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PruneNetworkSurveyDevices deletes devices last seen before a time that
// their survey has looked for since and not found: one of its runs that
// started later ran to its end. A survey that is paused, or whose runs fail,
// says nothing about its devices, so they stay. Those of a deleted survey go
// by age alone, as nothing will look for them again. One somebody labelled or
// ignored stays: the row is the only place that choice is kept.
func (s *Store) PruneNetworkSurveyDevices(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM network_survey_devices d WHERE d.last_seen < $1 AND d.label = '' AND NOT d.ignored
		AND (NOT EXISTS (SELECT 1 FROM network_surveys n WHERE n.id = d.survey_id)
			OR EXISTS (SELECT 1 FROM network_survey_runs r WHERE r.survey_id = d.survey_id
				AND r.status = 'succeeded' AND r.started_at > d.last_seen))`, before)
	if err != nil {
		return 0, fmt.Errorf("prune survey devices: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PruneApprovalRequests deletes requests decided, or expired, before a time.
// One a triage fix or rollout came from stays as long as that does, since it
// reads its state from the request.
func (s *Store) PruneApprovalRequests(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM approval_requests a WHERE a.state <> 'pending' AND a.run_state = ''
  AND COALESCE(a.decided_at, a.expires_at, a.requested_at) < $1
  AND NOT EXISTS (SELECT 1 FROM triage_fixes f WHERE f.approval_id = a.id)
  AND NOT EXISTS (SELECT 1 FROM triage_rollouts r WHERE r.approval_id = a.id)`, before)
	if err != nil {
		return 0, fmt.Errorf("prune approval requests: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PruneJumpGrants deletes access requests and grants that ended before a
// time, except those a recorded session was opened with: the session names
// who agreed to it by its grant, and sessions are never pruned.
func (s *Store) PruneJumpGrants(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM jump_grants g WHERE g.state <> 'pending'
  AND GREATEST(g.requested_at, g.decided_at, g.expires_at) < $1
  AND NOT EXISTS (SELECT 1 FROM shell_sessions x WHERE x.grant_id = g.id)
  AND NOT EXISTS (SELECT 1 FROM remote_sessions x WHERE x.grant_id = g.id)`, before)
	if err != nil {
		return 0, fmt.Errorf("prune jump grants: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PruneQuestionHistory deletes questions asked before a time.
func (s *Store) PruneQuestionHistory(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM question_history WHERE asked_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("prune question history: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PrunePlaybookRuns deletes playbook runs that ended before a time, with
// their step results.
func (s *Store) PrunePlaybookRuns(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM playbook_runs WHERE finished_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("prune playbook runs: %w", err)
	}
	return tag.RowsAffected(), nil
}

// pruneRunBatch bounds one transaction of PruneDeploymentRuns: the first
// clean-up of an old server can have years to delete.
const pruneRunBatch = 500

// PruneDeploymentRuns deletes deployment and patch runs started before a
// time, with their results, and older results that belong to no run. A run
// stays while anything about it is open or newer: a job, a rollout with rings
// to come, the patch schedule it holds, or the playbook it is a step of.
func (s *Store) PruneDeploymentRuns(ctx context.Context, before time.Time) (int64, error) {
	var total int64
	for {
		n, err := s.pruneRuns(ctx, before)
		total += n
		if err != nil {
			return total, fmt.Errorf("prune deployment runs: %w", err)
		}
		if n < pruneRunBatch {
			break
		}
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM deploy_jobs j WHERE j.updated_at < $1 AND j.status = ANY($2)
  AND NOT EXISTS (SELECT 1 FROM patch_job_runs r WHERE r.id = j.run_id)
  AND NOT EXISTS (SELECT 1 FROM playbook_runs b WHERE b.id = j.run_id)`, before, deployFinalStatuses); err != nil {
		return total, fmt.Errorf("prune deployment jobs: %w", err)
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM agent_actions a WHERE a.finished_at < $1
  AND NOT EXISTS (SELECT 1 FROM patch_job_runs r WHERE r.id = a.run_id)
  AND NOT EXISTS (SELECT 1 FROM playbook_runs b WHERE b.id = a.run_id)
  AND NOT EXISTS (SELECT 1 FROM deploy_jobs j WHERE j.id = a.id)`, before); err != nil {
		return total, fmt.Errorf("prune agent actions: %w", err)
	}
	return total, nil
}

func (s *Store) pruneRuns(ctx context.Context, before time.Time) (int64, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `SELECT p.id FROM patch_job_runs p WHERE p.started_at < $1
  AND NOT EXISTS (SELECT 1 FROM deploy_jobs j WHERE j.run_id = p.id AND (j.updated_at >= $1 OR NOT (j.status = ANY($2))))
  AND NOT EXISTS (SELECT 1 FROM agent_actions a WHERE a.run_id = p.id AND a.run_id <> '' AND (a.finished_at IS NULL OR a.finished_at >= $1))
  AND NOT EXISTS (SELECT 1 FROM playbook_runs b WHERE b.id = p.id)
  AND NOT EXISTS (SELECT 1 FROM patch_schedules h WHERE h.held_run_id = p.id)
  AND NOT EXISTS (SELECT 1 FROM ring_rollouts o WHERE o.status IN ('running','halted')
    AND (o.params->>'run_id' = p.id OR o.rings @> jsonb_build_array(jsonb_build_object('run_id', p.id))))
ORDER BY p.started_at LIMIT $3 FOR UPDATE OF p SKIP LOCKED`, before, deployFinalStatuses, pruneRunBatch)
	if err != nil {
		return 0, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(ids) == 0 {
		return 0, err
	}
	for _, q := range []string{
		`DELETE FROM deploy_jobs WHERE run_id = ANY($1)`,
		`DELETE FROM agent_actions WHERE run_id = ANY($1) AND run_id <> ''`,
		`DELETE FROM patch_job_runs WHERE id = ANY($1)`,
	} {
		if _, err := tx.Exec(ctx, q, ids); err != nil {
			return 0, err
		}
	}
	return int64(len(ids)), tx.Commit(ctx)
}

// PruneMDMCommands deletes Apple MDM commands that ended before a time.
// Three kinds stay whatever their age: the newest of each kind a Mac got and
// the newest it accepted, which say what is installed on it, and one that
// carries a PIN, the only way back into a Mac it locked.
func (s *Store) PruneMDMCommands(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM mdm_commands WHERE finished_at < $1 AND pin_sealed = '' AND uuid IN (
  SELECT uuid FROM (SELECT uuid, state,
      row_number() OVER (PARTITION BY udid, user_id, request_type, profile_id, params->>'identifier', state = 'cancelled'
        ORDER BY created_at DESC, uuid DESC) AS newest,
      row_number() OVER (PARTITION BY udid, user_id, request_type, profile_id, params->>'identifier', state = 'acknowledged'
        ORDER BY finished_at DESC, uuid DESC) AS newest_of_state
    FROM mdm_commands) c
  WHERE (c.newest > 1 OR c.state = 'cancelled') AND (c.newest_of_state > 1 OR c.state <> 'acknowledged'))`, before)
	if err != nil {
		return 0, fmt.Errorf("prune mdm commands: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PruneNetworkSurveyRuns deletes survey runs that ended before a time, except
// the newest of each survey, endpoint and set of networks that looked at
// them: a later run compares with it to tell which devices are new.
func (s *Store) PruneNetworkSurveyRuns(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM network_survey_runs WHERE finished_at < $1 AND id NOT IN (
  SELECT DISTINCT ON (survey_id, agent_id, subnets) id FROM network_survey_runs
  WHERE finished_at IS NOT NULL AND (status = 'succeeded' OR (status = 'timed_out' AND probes > 0))
  ORDER BY survey_id, agent_id, subnets, finished_at DESC, id)`, before)
	if err != nil {
		return 0, fmt.Errorf("prune network survey runs: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PruneAuditEvents deletes audit entries recorded before a time, once there
// is one a day older than that: each clean-up adds an entry of its own, and
// one a day says as much as one an hour.
func (s *Store) PruneAuditEvents(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM audit_events WHERE at < $1
  AND EXISTS (SELECT 1 FROM audit_events WHERE at < $2)`, before, before.Add(-24*time.Hour))
	if err != nil {
		return 0, fmt.Errorf("prune audit log: %w", err)
	}
	return tag.RowsAffected(), nil
}
