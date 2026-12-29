package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// EnforceQuarantine is a policy's setting to isolate an endpoint on which
// it keeps failing.
type EnforceQuarantine struct {
	Enabled bool `json:"enabled"`
	// AfterFailures is how many fixes of one setting have to fail in a row
	// on an endpoint first, 1 to MaxRemediationAttempts: after that many,
	// mustra stops trying and the count stops with it.
	AfterFailures int `json:"after_failures"`
	// MaxPerHour is how many endpoints the policy may quarantine in an
	// hour. One more turns the setting off.
	MaxPerHour int `json:"max_per_hour"`
	// SetBy is who saved the policy with this on. The quarantine acts as
	// them, and their permissions are checked again each time.
	SetBy string `json:"set_by,omitempty"`
	// StoppedAt and StoppedReason say when and why it turned itself off.
	StoppedAt     *time.Time `json:"stopped_at,omitempty"`
	StoppedReason string     `json:"stopped_reason,omitempty"`
}

// EnforceQuarantineHourly is the default for MaxPerHour.
const EnforceQuarantineHourly = 5

func (q EnforceQuarantine) withDefaults() EnforceQuarantine {
	if q.AfterFailures == 0 {
		q.AfterFailures = MaxRemediationAttempts
	}
	if q.MaxPerHour == 0 {
		q.MaxPerHour = EnforceQuarantineHourly
	}
	return q
}

// What ClaimEnforceQuarantine answers.
const (
	EnforceQuarantineClaimed  = "claimed"
	EnforceQuarantineRepeated = "repeated" // acted on these failures before
	EnforceQuarantineLimit    = "limit"    // reached the hourly limit; now off
	EnforceQuarantineInactive = "inactive" // off, not enforcing, or saved since by somebody else
)

// ClaimEnforceQuarantine decides, in one transaction, whether a policy may
// quarantine an endpoint, and records that it does. The policy is read
// again under a lock: a pass can outlast the edit that turned this off.
func (s *Store) ClaimEnforceQuarantine(ctx context.Context, id string, p EnforcePolicy, agentID, setting string) (string, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return "", fmt.Errorf("claim enforce quarantine: %w", err)
	}
	defer tx.Rollback(ctx)
	var limit int
	err = tx.QueryRow(ctx, `
SELECT quarantine_per_hour FROM enforce_policies
WHERE id = $1 AND enabled AND mode = 'enforce' AND quarantine_enabled AND NOT group_deleted
  AND quarantine_by = $2 AND quarantine_after = $3 FOR UPDATE`,
		p.ID, p.Quarantine.SetBy, p.Quarantine.AfterFailures).Scan(&limit)
	if errors.Is(err, pgx.ErrNoRows) {
		return EnforceQuarantineInactive, nil
	}
	if err != nil {
		return "", fmt.Errorf("read enforce quarantine: %w", err)
	}
	var open bool
	var others int
	if err := tx.QueryRow(ctx, `
SELECT coalesce(bool_or(agent_id = $2 AND cleared_at IS NULL), false),
       count(DISTINCT agent_id) FILTER (WHERE agent_id <> $2 AND at > now() - interval '1 hour')
FROM enforce_quarantines WHERE policy_id = $1`, p.ID, agentID).Scan(&open, &others); err != nil {
		return "", fmt.Errorf("count enforce quarantines: %w", err)
	}
	if open {
		return EnforceQuarantineRepeated, nil
	}
	if others >= limit {
		if _, err := tx.Exec(ctx, stopEnforceQuarantine, p.ID,
			fmt.Sprintf("it had acted on %d endpoint(s) within an hour, its limit, when another one failed", others)); err != nil {
			return "", fmt.Errorf("stop enforce quarantine: %w", err)
		}
		return EnforceQuarantineLimit, tx.Commit(ctx)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO enforce_quarantines (id, policy_id, agent_id, setting) VALUES ($1,$2,$3,$4)`,
		id, p.ID, agentID, setting); err != nil {
		return "", fmt.Errorf("record enforce quarantine: %w", err)
	}
	return EnforceQuarantineClaimed, tx.Commit(ctx)
}

const stopEnforceQuarantine = `
UPDATE enforce_policies SET quarantine_enabled = false, quarantine_stopped_at = now(), quarantine_stopped_reason = $2
WHERE id = $1 AND quarantine_enabled`

// StopEnforceQuarantine turns a policy's quarantine off and says why.
// stopped is false when it was off already, or is somebody else's by now.
func (s *Store) StopEnforceQuarantine(ctx context.Context, policyID, setBy, reason string) (stopped bool, err error) {
	tag, err := s.pool.Exec(ctx, stopEnforceQuarantine+` AND quarantine_by = $3`, policyID, reason, setBy)
	if err != nil {
		return false, fmt.Errorf("stop enforce quarantine: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// ClearEnforceQuarantine is called when a policy holds on an endpoint
// again: failing after that is a new failure, which it may act on.
func (s *Store) ClearEnforceQuarantine(ctx context.Context, policyID, agentID string) error {
	if _, err := s.pool.Exec(ctx, `
UPDATE enforce_quarantines SET cleared_at = now() WHERE policy_id = $1 AND agent_id = $2 AND cleared_at IS NULL`, policyID, agentID); err != nil {
		return fmt.Errorf("clear enforce quarantine: %w", err)
	}
	return nil
}
