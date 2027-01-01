package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Wake target statuses. "sent" is the only one that changes on its own:
// to "woke" when the endpoint checks in after the packets went out, or to
// "not_woken" at its deadline.
const (
	WakeAlreadyOnline = "already_online"
	WakeNoRelay       = "no_relay"
	WakeFailed        = "failed"
	WakeSent          = "sent"
	WakeWoke          = "woke"
	WakeNotWoken      = "not_woken"
)

// WakeRun is one wake request.
type WakeRun struct {
	ID              string    `json:"id"`
	RequestedBy     string    `json:"requested_by"`
	Source          string    `json:"source"`
	Summary         string    `json:"summary"`
	RelaysPerTarget int       `json:"relays_per_target"`
	WaitSeconds     int       `json:"wait_seconds"`
	CreatedAt       time.Time `json:"created_at"`
	// Counts by target status, filled by ListWakeRuns and GetWakeRun.
	Counts map[string]int `json:"counts"`
}

// WakeRelayUse is one relay's part in waking a target.
type WakeRelayUse struct {
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname"`
	Subnet   string `json:"subnet"`
	Sent     int    `json:"sent"`
	Error    string `json:"error,omitempty"`
}

// WakeTarget is one endpoint in a wake run.
type WakeTarget struct {
	RunID    string         `json:"run_id"`
	AgentID  string         `json:"agent_id"`
	Hostname string         `json:"hostname"`
	Status   string         `json:"status"`
	Reason   string         `json:"reason"`
	MACs     []string       `json:"macs"`
	Subnets  []string       `json:"subnets"`
	Relays   []WakeRelayUse `json:"relays"`
	// WakeReady is whether the endpoint had reported its network card as set
	// to wake it when the wake was sent: yes, no or unknown. Empty on runs
	// from before this was recorded.
	WakeReady string     `json:"wake_ready"`
	SentAt    *time.Time `json:"sent_at"`
	Deadline  *time.Time `json:"deadline"`
	WokeAt    *time.Time `json:"woke_at"`
}

// CreateWakeRun records a run and its targets in one transaction.
func (s *Store) CreateWakeRun(ctx context.Context, run WakeRun, targets []WakeTarget) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO wake_runs (id, requested_by, source, summary, relays_per_target, wait_seconds, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7)`, run.ID, run.RequestedBy, run.Source, run.Summary, run.RelaysPerTarget, run.WaitSeconds, run.CreatedAt); err != nil {
		return fmt.Errorf("insert wake run: %w", err)
	}
	for _, t := range targets {
		relays, _ := json.Marshal(nonNilRelays(t.Relays))
		if _, err := tx.Exec(ctx, `INSERT INTO wake_targets (run_id, agent_id, hostname, status, reason, macs, subnets, relays, sent_at, deadline, woke_at, wake_ready)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			run.ID, t.AgentID, t.Hostname, t.Status, t.Reason, nonNilStrings(t.MACs), nonNilStrings(t.Subnets), relays, t.SentAt, t.Deadline, t.WokeAt, t.WakeReady); err != nil {
			return fmt.Errorf("insert wake target: %w", err)
		}
	}
	return tx.Commit(ctx)
}

func nonNilRelays(r []WakeRelayUse) []WakeRelayUse {
	if r == nil {
		return []WakeRelayUse{}
	}
	return r
}

const wakeRunCounts = `COALESCE((SELECT jsonb_object_agg(status, n) FROM (SELECT status, count(*) AS n FROM wake_targets t WHERE t.run_id = r.id GROUP BY status) c), '{}'::jsonb)`

func scanWakeRun(row pgx.Row) (*WakeRun, error) {
	var r WakeRun
	var counts []byte
	if err := row.Scan(&r.ID, &r.RequestedBy, &r.Source, &r.Summary, &r.RelaysPerTarget, &r.WaitSeconds, &r.CreatedAt, &counts); err != nil {
		return nil, err
	}
	r.Counts = map[string]int{}
	_ = json.Unmarshal(counts, &r.Counts)
	return &r, nil
}

// ListWakeRuns returns the newest runs first, optionally only those that
// include agentID as a target.
func (s *Store) ListWakeRuns(ctx context.Context, agentID string, limit int) ([]WakeRun, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `SELECT r.id, r.requested_by, r.source, r.summary, r.relays_per_target, r.wait_seconds, r.created_at, `+wakeRunCounts+`
FROM wake_runs r
WHERE $1 = '' OR EXISTS (SELECT 1 FROM wake_targets t WHERE t.run_id = r.id AND t.agent_id = $1)
ORDER BY r.created_at DESC LIMIT $2`, agentID, limit)
	if err != nil {
		return nil, fmt.Errorf("list wake runs: %w", err)
	}
	defer rows.Close()
	out := []WakeRun{}
	for rows.Next() {
		r, err := scanWakeRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// GetWakeRun returns a run and its targets, or nil when there is none.
func (s *Store) GetWakeRun(ctx context.Context, id string) (*WakeRun, []WakeTarget, error) {
	r, err := scanWakeRun(s.pool.QueryRow(ctx, `SELECT r.id, r.requested_by, r.source, r.summary, r.relays_per_target, r.wait_seconds, r.created_at, `+wakeRunCounts+`
FROM wake_runs r WHERE r.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("get wake run: %w", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT run_id, agent_id, hostname, status, reason, macs, subnets, relays, sent_at, deadline, woke_at, wake_ready
FROM wake_targets WHERE run_id = $1 ORDER BY hostname, agent_id`, id)
	if err != nil {
		return nil, nil, fmt.Errorf("get wake targets: %w", err)
	}
	defer rows.Close()
	targets := []WakeTarget{}
	for rows.Next() {
		var t WakeTarget
		var relays []byte
		if err := rows.Scan(&t.RunID, &t.AgentID, &t.Hostname, &t.Status, &t.Reason, &t.MACs, &t.Subnets, &relays, &t.SentAt, &t.Deadline, &t.WokeAt, &t.WakeReady); err != nil {
			return nil, nil, err
		}
		_ = json.Unmarshal(relays, &t.Relays)
		t.Relays = nonNilRelays(t.Relays)
		targets = append(targets, t)
	}
	return r, targets, rows.Err()
}

// SettleWakeTargets moves waiting targets on: to "woke" when the endpoint
// has checked in since the packets went out, to "not_woken" once the
// deadline has passed. It returns how many changed each way.
func (s *Store) SettleWakeTargets(ctx context.Context, now time.Time) (woke, expired int64, err error) {
	tag, err := s.pool.Exec(ctx, `UPDATE wake_targets t SET status = 'woke', woke_at = a.last_heartbeat
FROM agents a
WHERE t.status = 'sent' AND a.agent_id = t.agent_id AND a.last_heartbeat > t.sent_at`)
	if err != nil {
		return 0, 0, fmt.Errorf("settle woken targets: %w", err)
	}
	woke = tag.RowsAffected()
	tag, err = s.pool.Exec(ctx, `UPDATE wake_targets SET status = 'not_woken',
  reason = 'magic packets were sent but the endpoint did not check in within ' || (EXTRACT(EPOCH FROM (deadline - sent_at))::int / 60) || ' minute(s); check that Wake-on-LAN is enabled in its firmware and network card, that it is on mains power, and that it was asleep or off rather than unplugged'
WHERE status = 'sent' AND deadline <= $1`, now)
	if err != nil {
		return woke, 0, fmt.Errorf("expire wake targets: %w", err)
	}
	return woke, tag.RowsAffected(), nil
}

// PruneWakeRuns deletes runs older than before.
func (s *Store) PruneWakeRuns(ctx context.Context, before time.Time) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM wake_runs WHERE created_at < $1`, before)
	return err
}

// SaveWakePassword keeps an endpoint's sealed SecureOn password.
func (s *Store) SaveWakePassword(ctx context.Context, agentID, sealed, by string) error {
	// A static group can still name an endpoint that was removed.
	_, err := s.pool.Exec(ctx, `INSERT INTO wake_passwords (agent_id, sealed, saved_by)
		SELECT agent_id, $2, $3 FROM agents WHERE agent_id = $1
		ON CONFLICT (agent_id) DO UPDATE SET sealed = EXCLUDED.sealed, saved_by = EXCLUDED.saved_by, updated_at = now()`, agentID, sealed, by)
	if err != nil {
		return fmt.Errorf("save wake password: %w", err)
	}
	return nil
}

// DeleteWakePassword forgets it.
func (s *Store) DeleteWakePassword(ctx context.Context, agentID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM wake_passwords WHERE agent_id = $1`, agentID)
	if err != nil {
		return fmt.Errorf("delete wake password: %w", err)
	}
	return nil
}

// WakePasswords returns the sealed passwords of those endpoints that have
// one, by agent ID.
func (s *Store) WakePasswords(ctx context.Context, agentIDs []string) (map[string]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent_id, sealed FROM wake_passwords WHERE agent_id = ANY($1)`, agentIDs)
	if err != nil {
		return nil, fmt.Errorf("list wake passwords: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, sealed string
		if err := rows.Scan(&id, &sealed); err != nil {
			return nil, err
		}
		out[id] = sealed
	}
	return out, rows.Err()
}
