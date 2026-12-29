package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// FindingRun is one finding a trigger is about to act on.
type FindingRun struct {
	ID         string
	TriggerID  string
	PlaybookID string
	AgentID    string
	// Key identifies the finding, so that one is never acted on twice.
	Key     string
	Finding string // for people
	// SeenAt is when what was found happened.
	SeenAt time.Time
	// Authors may not approve the run's own approval steps.
	Authors []string
}

// What ClaimFindingTrigger answers.
const (
	FindingClaimed  = "claimed"
	FindingRepeated = "repeated" // acted on before
	FindingCooldown = "cooldown" // the playbook ran on this endpoint too recently
	FindingLimit    = "limit"    // the trigger reached its hourly limit and is now off
	FindingInactive = "inactive" // off, not a finding trigger, or armed after the finding
)

// ClaimFindingTrigger decides, in one transaction, whether a trigger may
// act on a finding, and records that it does. first is true for the first
// finding a cooldown holds back. The lock is on the playbook,
// not the trigger, because the cooldown is the playbook's: two triggers on
// one playbook must not each run it on the same endpoint.
func (s *Store) ClaimFindingTrigger(ctx context.Context, r FindingRun) (outcome string, first bool, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", false, fmt.Errorf("claim finding trigger: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT 1 FROM playbooks WHERE id = $1 FOR UPDATE`, r.PlaybookID); err != nil {
		return "", false, fmt.Errorf("lock playbook: %w", err)
	}
	var cooldown, limit int
	err = tx.QueryRow(ctx, `
SELECT min_interval_seconds, max_endpoints_per_hour FROM playbook_triggers
WHERE id = $1 AND playbook_id = $2 AND kind = 'finding' AND enabled AND armed_at <= $3 FOR UPDATE`,
		r.TriggerID, r.PlaybookID, r.SeenAt).Scan(&cooldown, &limit)
	if errors.Is(err, pgx.ErrNoRows) {
		return FindingInactive, false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("read finding trigger: %w", err)
	}
	var repeated bool
	var recent string
	err = tx.QueryRow(ctx, `
SELECT coalesce(bool_or(finding_key = $3), false),
       coalesce((array_agg(id ORDER BY at DESC) FILTER (WHERE at > now() - make_interval(secs => $4)))[1], '')
FROM playbook_finding_runs WHERE playbook_id = $1 AND agent_id = $2`, r.PlaybookID, r.AgentID, r.Key, cooldown).Scan(&repeated, &recent)
	if err != nil {
		return "", false, fmt.Errorf("read finding runs: %w", err)
	}
	if repeated {
		return FindingRepeated, false, nil
	}
	if recent != "" {
		var n int
		if err := tx.QueryRow(ctx, `UPDATE playbook_finding_runs SET skipped = skipped + 1 WHERE id = $1 RETURNING skipped`, recent).Scan(&n); err != nil {
			return "", false, fmt.Errorf("count held finding: %w", err)
		}
		return FindingCooldown, n == 1, tx.Commit(ctx)
	}
	var others int
	if err := tx.QueryRow(ctx, `
SELECT count(DISTINCT agent_id) FROM playbook_finding_runs
WHERE trigger_id = $1 AND agent_id <> $2 AND at > now() - interval '1 hour'`, r.TriggerID, r.AgentID).Scan(&others); err != nil {
		return "", false, fmt.Errorf("count finding runs: %w", err)
	}
	if others >= limit {
		if _, err := tx.Exec(ctx, `UPDATE playbook_triggers SET enabled = false, stopped_at = now(), stopped_reason = $2 WHERE id = $1`,
			r.TriggerID, fmt.Sprintf("it had acted on %d endpoints within an hour, its limit, when another finding arrived: %s", others, r.Finding)); err != nil {
			return "", false, fmt.Errorf("stop finding trigger: %w", err)
		}
		return FindingLimit, true, tx.Commit(ctx)
	}
	if _, err := tx.Exec(ctx, `
INSERT INTO playbook_finding_runs (id, trigger_id, playbook_id, agent_id, finding_key, finding, authors)
VALUES ($1,$2,$3,$4,$5,$6,$7)`, r.ID, r.TriggerID, r.PlaybookID, r.AgentID, r.Key, r.Finding, nonNilStrings(r.Authors)); err != nil {
		return "", false, fmt.Errorf("record finding run: %w", err)
	}
	if _, err := tx.Exec(ctx, `UPDATE playbook_triggers SET last_fired_at = now(), fire_count = fire_count + 1, last_detail = $2 WHERE id = $1`,
		r.TriggerID, r.Finding); err != nil {
		return "", false, fmt.Errorf("mark finding trigger: %w", err)
	}
	return FindingClaimed, true, tx.Commit(ctx)
}

// SetFindingRun ties a claimed finding to the playbook run it started.
func (s *Store) SetFindingRun(ctx context.Context, id, runID string) error {
	if _, err := s.pool.Exec(ctx, `UPDATE playbook_finding_runs SET run_id = $2 WHERE id = $1`, id, runID); err != nil {
		return fmt.Errorf("record finding run: %w", err)
	}
	return nil
}

// FindingRunAuthors are the people a finding-started run acts as; found is
// false when the run did not come from a finding.
func (s *Store) FindingRunAuthors(ctx context.Context, runID string) (authors []string, found bool, err error) {
	err = s.pool.QueryRow(ctx, `SELECT authors FROM playbook_finding_runs WHERE run_id = $1 AND run_id <> ''`, runID).Scan(&authors)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("finding run authors: %w", err)
	}
	return authors, true, nil
}
