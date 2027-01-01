package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Quarantine states. Failed means the endpoint is not isolated (the agent
// refused, rolled back, or never answered); release_failed means it still
// is. The console shows each differently because they call for different
// things: the first for another attempt, the second for someone to look.
const (
	QuarantineQuarantining  = "quarantining"
	QuarantineQuarantined   = "quarantined"
	QuarantineReleasing     = "releasing"
	QuarantineReleased      = "released"
	QuarantineFailed        = "failed"
	QuarantineReleaseFailed = "release_failed"
	QuarantineUnsupported   = "unsupported"
)

// EndpointQuarantine is one endpoint's network quarantine state.
type EndpointQuarantine struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	// State is quarantining, quarantined, releasing, released, failed,
	// release_failed or unsupported.
	State string `json:"state"`
	// Reason is the operator's reason for the latest change.
	Reason      string                  `json:"reason"`
	RequestedBy string                  `json:"requested_by"`
	Allow       []proto.QuarantineAllow `json:"allow"`
	RunID       string                  `json:"run_id"`
	ActionID    string                  `json:"action_id"`
	// Detail is the endpoint's own account of the latest outcome.
	Detail string `json:"detail"`
	// Backend is the firewall holding the rules (nftables, iptables,
	// windows-firewall, pf), as the agent reported it.
	Backend string `json:"backend"`
	// Kept is what the agent kept reachable: broker addresses and DNS
	// resolvers as it resolved them, and the exceptions.
	Kept []string `json:"kept"`
	// QuarantinedAt is when isolation last took effect.
	QuarantinedAt *time.Time `json:"quarantined_at,omitempty"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

const quarantineCols = `q.agent_id, coalesce(a.hostname, ''), coalesce(a.os, ''), q.state, q.reason, q.requested_by,
q.allow, q.run_id, q.action_id, q.detail, q.backend, q.kept, q.quarantined_at, q.updated_at`

func scanQuarantine(row pgx.Row) (*EndpointQuarantine, error) {
	var q EndpointQuarantine
	var allow []byte
	if err := row.Scan(&q.AgentID, &q.Hostname, &q.OS, &q.State, &q.Reason, &q.RequestedBy,
		&allow, &q.RunID, &q.ActionID, &q.Detail, &q.Backend, &q.Kept, &q.QuarantinedAt, &q.UpdatedAt); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(allow, &q.Allow); err != nil {
		return nil, fmt.Errorf("decode quarantine exceptions: %w", err)
	}
	if q.Allow == nil {
		q.Allow = []proto.QuarantineAllow{}
	}
	if q.Kept == nil {
		q.Kept = []string{}
	}
	return &q, nil
}

// GetEndpointQuarantine returns one endpoint's state, or nil when it has
// never been quarantined.
func (s *Store) GetEndpointQuarantine(ctx context.Context, agentID string) (*EndpointQuarantine, error) {
	q, err := scanQuarantine(s.pool.QueryRow(ctx, `SELECT `+quarantineCols+`
FROM endpoint_quarantine q LEFT JOIN agents a ON a.agent_id = q.agent_id WHERE q.agent_id = $1`, agentID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get endpoint quarantine: %w", err)
	}
	return q, nil
}

// ListEndpointQuarantines returns every endpoint whose quarantine is not
// simply released: isolated, changing, or in a failed state someone should
// see. One that was removed from the inventory is left out until it
// registers again. Most recently changed first.
func (s *Store) ListEndpointQuarantines(ctx context.Context) ([]EndpointQuarantine, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+quarantineCols+`
FROM endpoint_quarantine q JOIN agents a ON a.agent_id = q.agent_id
WHERE q.state <> 'released' ORDER BY q.updated_at DESC`)
	if err != nil {
		return nil, fmt.Errorf("list endpoint quarantines: %w", err)
	}
	defer rows.Close()
	out := []EndpointQuarantine{}
	for rows.Next() {
		q, err := scanQuarantine(rows)
		if err != nil {
			return nil, fmt.Errorf("scan endpoint quarantine: %w", err)
		}
		out = append(out, *q)
	}
	return out, rows.Err()
}

// forgetQuarantines drops the quarantine of endpoints that no longer exist,
// except where the machine may still be isolated: its agent can register
// again, and someone then has to be able to release it.
func (s *Store) forgetQuarantines(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM endpoint_quarantine q
WHERE q.state IN ('released', 'failed', 'unsupported') AND NOT EXISTS (SELECT 1 FROM agents a WHERE a.agent_id = q.agent_id)`); err != nil {
		return fmt.Errorf("forget the quarantine of removed endpoints: %w", err)
	}
	return nil
}

// BeginEndpointQuarantine moves an endpoint into quarantining or releasing
// for a new operation, but only from one of the states in from (no row
// counts as "released"), or from an operation in progress that has been
// silent for longer than stale: an agent that died mid-change must not pin
// the endpoint forever. It reports false, changing nothing, when the
// transition is not allowed; the caller reads the current state to say why.
//
// Each statement is a single conditional write, so two operators clicking
// at once cannot both start.
func (s *Store) BeginEndpointQuarantine(ctx context.Context, q EndpointQuarantine, from []string, stale time.Duration) (bool, error) {
	allow := q.Allow
	if allow == nil {
		allow = []proto.QuarantineAllow{}
	}
	raw, err := json.Marshal(allow)
	if err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx, `
UPDATE endpoint_quarantine SET
    state = $2, reason = $3, requested_by = $4,
    -- A release keeps the exceptions it is releasing, for the record.
    allow = CASE WHEN $2 = 'quarantining' THEN $5::jsonb ELSE allow END,
    run_id = $6, action_id = $7, detail = '', updated_at = now()
WHERE agent_id = $1
  AND (state = ANY($8::text[])
       OR (state IN ('quarantining', 'releasing') AND updated_at < now() - make_interval(secs => $9)))`,
		q.AgentID, q.State, q.Reason, q.RequestedBy, raw, q.RunID, q.ActionID, from, stale.Seconds())
	if err != nil {
		return false, fmt.Errorf("begin endpoint quarantine: %w", err)
	}
	if tag.RowsAffected() > 0 {
		return true, nil
	}
	if !slices.Contains(from, QuarantineReleased) {
		return false, nil
	}
	// Never quarantined before: a first row, unless one appeared meanwhile.
	tag, err = s.pool.Exec(ctx, `
INSERT INTO endpoint_quarantine (agent_id, state, reason, requested_by, allow, run_id, action_id)
VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (agent_id) DO NOTHING`,
		q.AgentID, q.State, q.Reason, q.RequestedBy, raw, q.RunID, q.ActionID)
	if err != nil {
		return false, fmt.Errorf("begin endpoint quarantine: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// FinishEndpointQuarantine records an outcome for the operation actionID.
// A result for any other operation (a late one, or one superseded by a
// newer change) changes nothing and reports false.
func (s *Store) FinishEndpointQuarantine(ctx context.Context, agentID, actionID, state, detail, backend string, kept []string) (bool, error) {
	if kept == nil {
		kept = []string{}
	}
	tag, err := s.pool.Exec(ctx, `
UPDATE endpoint_quarantine SET
    state = $3, detail = $4,
    backend = CASE WHEN $5 = '' THEN backend ELSE $5 END,
    kept = $6,
    quarantined_at = CASE WHEN $3 = 'quarantined' AND state <> 'quarantined' THEN now() ELSE quarantined_at END,
    updated_at = now()
WHERE agent_id = $1 AND action_id = $2`, agentID, actionID, state, detail, backend, kept)
	if err != nil {
		return false, fmt.Errorf("finish endpoint quarantine: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}
