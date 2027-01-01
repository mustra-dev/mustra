package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/proto"
)

// CatalogRequest is somebody asking for an item their machine isn't
// entitled to.
type CatalogRequest struct {
	ID          string     `json:"id"`
	ItemID      string     `json:"item_id"`
	ItemName    string     `json:"item_name"` // joined for display
	AgentID     string     `json:"agent_id"`
	Hostname    string     `json:"hostname"` // joined for display
	RequestedBy string     `json:"requested_by"`
	Reason      string     `json:"reason"`
	Status      string     `json:"status"`
	RequestedAt time.Time  `json:"requested_at"`
	DecidedAt   *time.Time `json:"decided_at"`
	DecidedBy   string     `json:"decided_by"`
	// RevokedAt and RevokedBy are set when an approval was taken back
	// (status "revoked"); DecidedAt and DecidedBy still say who granted it.
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	RevokedBy string     `json:"revoked_by,omitempty"`
}

func (s *Store) CreateCatalogRequest(ctx context.Context, r CatalogRequest) error {
	const q = `
INSERT INTO catalog_requests (id, item_id, agent_id, requested_by, reason)
VALUES ($1, $2, $3, $4, $5)`
	if _, err := s.pool.Exec(ctx, q, r.ID, r.ItemID, r.AgentID, r.RequestedBy, r.Reason); err != nil {
		return fmt.Errorf("create catalog request: %w", err)
	}
	return nil
}

// ListCatalogRequests returns, newest first, every request that waits or is
// approved, since those can be decided or revoked, and what else is among the
// 200 newest.
func (s *Store) ListCatalogRequests(ctx context.Context) ([]CatalogRequest, error) {
	const q = `
SELECT r.id, r.item_id, i.name, r.agent_id, a.hostname, r.requested_by, r.reason,
       r.status, r.requested_at, r.decided_at, r.decided_by, r.revoked_at, r.revoked_by
FROM catalog_requests r
-- software_packages, not catalog_items: a request names a package, and
-- joining the superseded table meant the approval queue read names from a
-- place the requested item usually is not.
JOIN software_packages i ON i.id = r.item_id
JOIN agents a ON a.agent_id = r.agent_id
WHERE r.status IN ('pending', 'approved')
   OR r.id IN (SELECT id FROM catalog_requests ORDER BY requested_at DESC LIMIT 200)
ORDER BY r.requested_at DESC`
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list catalog requests: %w", err)
	}
	defer rows.Close()
	var out []CatalogRequest
	for rows.Next() {
		var r CatalogRequest
		if err := rows.Scan(&r.ID, &r.ItemID, &r.ItemName, &r.AgentID, &r.Hostname, &r.RequestedBy,
			&r.Reason, &r.Status, &r.RequestedAt, &r.DecidedAt, &r.DecidedBy, &r.RevokedAt, &r.RevokedBy); err != nil {
			return nil, fmt.Errorf("scan catalog request: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetCatalogRequest returns one request, or nil when there is none. The
// joins are LEFT: a request whose package or endpoint is gone still exists.
func (s *Store) GetCatalogRequest(ctx context.Context, id string) (*CatalogRequest, error) {
	const q = `
SELECT r.id, r.item_id, COALESCE(i.name, ''), r.agent_id, COALESCE(a.hostname, ''), r.requested_by, r.reason,
       r.status, r.requested_at, r.decided_at, r.decided_by, r.revoked_at, r.revoked_by
FROM catalog_requests r
LEFT JOIN software_packages i ON i.id = r.item_id
LEFT JOIN agents a ON a.agent_id = r.agent_id
WHERE r.id = $1`
	var r CatalogRequest
	err := s.pool.QueryRow(ctx, q, id).Scan(&r.ID, &r.ItemID, &r.ItemName, &r.AgentID, &r.Hostname, &r.RequestedBy,
		&r.Reason, &r.Status, &r.RequestedAt, &r.DecidedAt, &r.DecidedBy, &r.RevokedAt, &r.RevokedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get catalog request: %w", err)
	}
	return &r, nil
}

// ApprovedRequestExists is how an approval becomes an entitlement: the
// device is offered the item because someone said yes, without having to
// be moved into a group.
func (s *Store) ApprovedRequestExists(ctx context.Context, itemID, agentID string) (bool, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
SELECT count(*) FROM catalog_requests
WHERE item_id = $1 AND agent_id = $2 AND status = 'approved'`, itemID, agentID).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("check approved request: %w", err)
	}
	return n > 0, nil
}

// ApprovedCatalogRequestsFor returns an endpoint's approved requests, the
// latest decision for each package.
func (s *Store) ApprovedCatalogRequestsFor(ctx context.Context, agentID string) ([]CatalogRequest, error) {
	rows, err := s.pool.Query(ctx, `
SELECT DISTINCT ON (r.item_id) r.id, r.item_id, i.name, r.agent_id, r.requested_by, r.reason, r.status, r.requested_at, r.decided_at, r.decided_by
FROM catalog_requests r JOIN software_packages i ON i.id = r.item_id
WHERE r.agent_id = $1 AND r.status = 'approved' ORDER BY r.item_id, r.decided_at DESC NULLS LAST`, agentID)
	if err != nil {
		return nil, fmt.Errorf("approved catalog requests: %w", err)
	}
	defer rows.Close()
	var out []CatalogRequest
	for rows.Next() {
		var r CatalogRequest
		if err := rows.Scan(&r.ID, &r.ItemID, &r.ItemName, &r.AgentID, &r.RequestedBy, &r.Reason, &r.Status, &r.RequestedAt, &r.DecidedAt, &r.DecidedBy); err != nil {
			return nil, fmt.Errorf("scan approved catalog request: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// CopyCatalogApproval grants agentID what request fromID grants another
// endpoint, as a new request approved by who. It reports false when there is
// nothing to copy any more (the approval was revoked meanwhile) or agentID
// already has an approval for that package.
func (s *Store) CopyCatalogApproval(ctx context.Context, fromID, newID, agentID, reason, who string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
INSERT INTO catalog_requests (id, item_id, agent_id, requested_by, reason, status, requested_at, decided_at, decided_by)
SELECT $2, r.item_id, $3, r.requested_by, $4, 'approved', now(), now(), $5
FROM catalog_requests r WHERE r.id = $1 AND r.status = 'approved'
  AND NOT EXISTS (SELECT 1 FROM catalog_requests n WHERE n.item_id = r.item_id AND n.agent_id = $3 AND n.status = 'approved')`,
		fromID, newID, agentID, reason, who)
	if err != nil {
		return false, fmt.Errorf("copy catalog approval: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// Why DecideCatalogRequest or RevokeCatalogRequest changed nothing.
var (
	ErrNoSuchCatalogRequest      = errors.New("no such catalog request")
	ErrCatalogRequestDecided     = errors.New("that request has already been decided")
	ErrCatalogRequestNotApproved = errors.New("only an approved request can be revoked")
)

// DecideCatalogRequest decides a pending request and returns it, with the
// item and endpoint names for the audit record. Only a pending one: an
// approval is an entitlement, so turning a denial into one later, or
// overwriting who decided, would lose the first decision.
func (s *Store) DecideCatalogRequest(ctx context.Context, id, status, decidedBy string) (*CatalogRequest, error) {
	return s.moveCatalogRequest(ctx, id, `UPDATE catalog_requests SET status = $2, decided_at = now(), decided_by = $3
  WHERE id = $1 AND status = 'pending' RETURNING *`, status, decidedBy, ErrCatalogRequestDecided)
}

// RevokeCatalogRequest takes back an approval, and with it the entitlement,
// which ApprovedRequestExists reads from the status. The endpoint's other
// approved requests for the same package go with it: a request can be filed
// and approved twice, and revoking one of them must not leave the endpoint
// entitled by the other.
func (s *Store) RevokeCatalogRequest(ctx context.Context, id, revokedBy string) (*CatalogRequest, error) {
	return s.moveCatalogRequest(ctx, id, `UPDATE catalog_requests r SET status = $2, revoked_at = now(), revoked_by = $3
  FROM catalog_requests t WHERE t.id = $1 AND t.status = 'approved'
    AND r.item_id = t.item_id AND r.agent_id = t.agent_id AND r.status = 'approved'
  RETURNING r.*`, "revoked", revokedBy, ErrCatalogRequestNotApproved)
}

// moveCatalogRequest runs an UPDATE that moves a request to a new status
// ($1 is the request, $2 the status, $3 who did it) and returns the request,
// or refused when the update left it alone.
func (s *Store) moveCatalogRequest(ctx context.Context, id, update, to, by string, refused error) (*CatalogRequest, error) {
	q := `
WITH d AS (
  ` + update + `
)
SELECT d.id, d.item_id, COALESCE(i.name, ''), d.agent_id, COALESCE(a.hostname, ''), d.requested_by,
       d.reason, d.status, d.requested_at, d.decided_at, d.decided_by, d.revoked_at, d.revoked_by
FROM d
LEFT JOIN software_packages i ON i.id = d.item_id
LEFT JOIN agents a ON a.agent_id = d.agent_id
WHERE d.id = $1`
	var r CatalogRequest
	err := s.pool.QueryRow(ctx, q, id, to, by).Scan(&r.ID, &r.ItemID, &r.ItemName, &r.AgentID,
		&r.Hostname, &r.RequestedBy, &r.Reason, &r.Status, &r.RequestedAt, &r.DecidedAt, &r.DecidedBy, &r.RevokedAt, &r.RevokedBy)
	if err == nil {
		return &r, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("mark catalog request %s: %w", to, err)
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM catalog_requests WHERE id = $1)`, id).Scan(&exists); err != nil {
		return nil, fmt.Errorf("mark catalog request %s: %w", to, err)
	}
	if exists {
		return nil, refused
	}
	return nil, ErrNoSuchCatalogRequest
}

// PendingRequestFor reports whether this device already has an undecided
// request for an item, so Self Service can say "pending" instead of
// offering the button again.
func (s *Store) PendingRequestFor(ctx context.Context, itemID, agentID string) (bool, error) {
	var n int
	err := s.pool.QueryRow(ctx, `
SELECT count(*) FROM catalog_requests
WHERE item_id = $1 AND agent_id = $2 AND status = 'pending'`, itemID, agentID).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("check pending request: %w", err)
	}
	return n > 0, nil
}

// AgentAction is one thing mustra did to a device.
type AgentAction struct {
	ID          string     `json:"id"`
	RunID       string     `json:"run_id"`
	AgentID     string     `json:"agent_id"`
	Kind        string     `json:"kind"`
	Summary     string     `json:"summary"`
	Status      string     `json:"status"`
	Detail      string     `json:"detail"`
	RequestedBy string     `json:"requested_by"`
	StartedAt   time.Time  `json:"started_at"`
	FinishedAt  *time.Time `json:"finished_at"`
}

// SetActionRestart records how a patch job should restart the endpoint
// afterwards; ActionRestart reads it back when a held job is dispatched.
func (s *Store) SetActionRestart(ctx context.Context, id, mode string, warnMinutes int) error {
	_, err := s.pool.Exec(ctx, `UPDATE agent_actions SET restart_mode = $2, restart_warn_minutes = $3 WHERE id = $1`, id, mode, warnMinutes)
	return err
}

func (s *Store) ActionRestart(ctx context.Context, id string) (mode string, warnMinutes int, err error) {
	err = s.pool.QueryRow(ctx, `SELECT restart_mode, restart_warn_minutes FROM agent_actions WHERE id = $1`, id).Scan(&mode, &warnMinutes)
	return mode, warnMinutes, err
}

// SetActionPatchOnly records the packages a patch job is narrowed to.
func (s *Store) SetActionPatchOnly(ctx context.Context, id string, packages []string) error {
	raw, err := json.Marshal(packages)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE agent_actions SET patch_only = $2 WHERE id = $1`, id, raw)
	return err
}

// ActionPatchOnly returns the packages a patch job is narrowed to, or nil
// when it applies everything pending.
func (s *Store) ActionPatchOnly(ctx context.Context, id string) ([]string, error) {
	var raw []byte
	if err := s.pool.QueryRow(ctx, `SELECT patch_only FROM agent_actions WHERE id = $1`, id).Scan(&raw); err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

func (s *Store) StartAgentAction(ctx context.Context, a AgentAction) error {
	const q = `
INSERT INTO agent_actions (id, agent_id, kind, summary, status, requested_by, run_id)
VALUES ($1, $2, $3, $4, 'started', $5, $6)`
	if _, err := s.pool.Exec(ctx, q, a.ID, a.AgentID, a.Kind, a.Summary, a.RequestedBy, a.RunID); err != nil {
		return fmt.Errorf("start agent action: %w", err)
	}
	return nil
}

// QueueAgentActions records actions whose turn has yet to come, all or none;
// only an endpoint deleted meanwhile is left out.
// They read "pending", which an agent's restart does not interrupt: nothing
// has been sent to it.
func (s *Store) QueueAgentActions(ctx context.Context, actions []AgentAction) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("queue agent actions: %w", err)
	}
	defer tx.Rollback(ctx)
	for _, a := range actions {
		if _, err := tx.Exec(ctx, `
INSERT INTO agent_actions (id, agent_id, kind, summary, status, requested_by, run_id)
SELECT $1, agent_id, $3, $4, 'pending', $5, $6 FROM agents WHERE agent_id = $2`, a.ID, a.AgentID, a.Kind, a.Summary, a.RequestedBy, a.RunID); err != nil {
			return fmt.Errorf("queue agent actions: %w", err)
		}
	}
	return tx.Commit(ctx)
}

// BeginQueuedAction marks a queued action as started now that it is its turn,
// and reports whether it was still waiting for it.
func (s *Store) BeginQueuedAction(ctx context.Context, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE agent_actions SET status = 'started', started_at = now()
WHERE id = $1 AND status = 'pending' AND finished_at IS NULL`, id)
	if err != nil {
		return false, fmt.Errorf("begin queued action: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// CloseLostSoftwareQueue closes the commands that were still queued when the
// server stopped. The queue was in its memory, so their turn never comes.
func (s *Store) CloseLostSoftwareQueue(ctx context.Context, detail string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE agent_actions SET status = 'cancelled', detail = $1, finished_at = now()
WHERE status = 'pending' AND finished_at IS NULL AND kind LIKE 'software\_%'
  AND NOT EXISTS (SELECT 1 FROM deploy_jobs j WHERE j.id = agent_actions.id)`, detail)
	if err != nil {
		return 0, fmt.Errorf("close lost software queue: %w", err)
	}
	return tag.RowsAffected(), nil
}

// CloseLostPatchQueue closes the patch jobs whose turn had not come when the
// server stopped. They read "no_response", which is how a ring counts the
// endpoints it did not get to.
func (s *Store) CloseLostPatchQueue(ctx context.Context, detail string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE agent_actions SET status = 'no_response', detail = $1, finished_at = now()
WHERE status = 'pending' AND finished_at IS NULL AND kind = 'patch_apply'`, detail)
	if err != nil {
		return 0, fmt.Errorf("close lost patch queue: %w", err)
	}
	return tag.RowsAffected(), nil
}

// StartAgentActionOnce records an action unless its ID is already there, and
// reports whether it did. A caller that derives the ID from what it is about
// to do gets a guard that outlives the process: the row says it was done.
func (s *Store) StartAgentActionOnce(ctx context.Context, a AgentAction) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
INSERT INTO agent_actions (id, agent_id, kind, summary, status, requested_by, run_id)
VALUES ($1, $2, $3, $4, 'started', $5, $6) ON CONFLICT (id) DO NOTHING`, a.ID, a.AgentID, a.Kind, a.Summary, a.RequestedBy, a.RunID)
	if err != nil {
		return false, fmt.Errorf("start agent action: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// SoftwareActionsForRun is each endpoint's software action in a run.
func (s *Store) SoftwareActionsForRun(ctx context.Context, runID string) (map[string]AgentAction, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, agent_id, status FROM agent_actions
WHERE run_id = $1 AND kind LIKE 'software\_%'`, runID)
	if err != nil {
		return nil, fmt.Errorf("software actions for run: %w", err)
	}
	defer rows.Close()
	out := map[string]AgentAction{}
	for rows.Next() {
		a := AgentAction{RunID: runID}
		if err := rows.Scan(&a.ID, &a.AgentID, &a.Status); err != nil {
			return nil, fmt.Errorf("scan software action: %w", err)
		}
		out[a.AgentID] = a
	}
	return out, rows.Err()
}

// FinishAgentAction closes an action. agentID scopes the update as defence
// in depth: an action id names one agent's action, and a result is
// attributed to an agent from its subject, so a result from one agent must
// never close another's action. Pass "" only from server-internal callers
// that are not acting on an agent-reported id.
func (s *Store) FinishAgentAction(ctx context.Context, agentID, id, status, detail string) error {
	if _, err := s.pool.Exec(ctx, finishAgentAction, id, status, storableText(detail), agentID); err != nil {
		return fmt.Errorf("finish agent action: %w", err)
	}
	return nil
}

const finishAgentAction = `UPDATE agent_actions SET status = $2, detail = $3, finished_at = now()
WHERE id = $1 AND ($4 = '' OR agent_id = $4)`

// VerifyPendingRestart closes an action left at "pending restart" with the
// agent's check after the restart, adding that check to its transcript.
// It reports false, changing nothing, when the action has moved on since
// (cancelled, or already closed by an earlier report).
func (s *Store) VerifyPendingRestart(ctx context.Context, agentID, id, status, note string) (bool, error) {
	const q = `UPDATE agent_actions SET status = $3, detail = $4 || E'\n\n' || detail, finished_at = now()
WHERE id = $1 AND agent_id = $2 AND status = 'pending_restart'`
	tag, err := s.pool.Exec(ctx, q, id, agentID, status, storableText(note))
	if err != nil {
		return false, fmt.Errorf("verify pending restart: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

func (s *Store) ListAgentActions(ctx context.Context, agentID string, limit int) ([]AgentAction, error) {
	const q = `
SELECT id, coalesce(run_id, ''), agent_id, kind, summary, status, detail, requested_by, started_at, finished_at
FROM agent_actions WHERE agent_id = $1 ORDER BY started_at DESC LIMIT $2`
	rows, err := s.pool.Query(ctx, q, agentID, limit)
	if err != nil {
		return nil, fmt.Errorf("list agent actions: %w", err)
	}
	defer rows.Close()
	var out []AgentAction
	for rows.Next() {
		var a AgentAction
		if err := rows.Scan(&a.ID, &a.RunID, &a.AgentID, &a.Kind, &a.Summary, &a.Status, &a.Detail,
			&a.RequestedBy, &a.StartedAt, &a.FinishedAt); err != nil {
			return nil, fmt.Errorf("scan agent action: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// ActionExplainingChanges answers what mustra last did on an endpoint, at or
// after since, that can have changed files there. Asking a person something,
// collecting evidence, ending a process or isolating the endpoint does not,
// and those are what an operator does when a change is not expected. A job
// that has not begun does not either; one that failed may have.
func (s *Store) ActionExplainingChanges(ctx context.Context, agentID string, since time.Time) (summary string, found bool, err error) {
	err = s.pool.QueryRow(ctx, `SELECT summary FROM agent_actions
WHERE agent_id = $1 AND coalesce(finished_at, started_at) >= $2
  AND kind <> ALL($3) AND status NOT IN ('pending', 'waiting')
ORDER BY started_at DESC LIMIT 1`, agentID, since,
		[]string{"end_user_notification", "survey", "evidence", "live_response", proto.KindQuarantine}).Scan(&summary)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("find an action that explains changes: %w", err)
	}
	return summary, true, nil
}

// CountAgentActions counts every action recorded for one device.
func (s *Store) CountAgentActions(ctx context.Context, agentID string) (int, error) {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*)::int FROM agent_actions WHERE agent_id = $1`, agentID).Scan(&n); err != nil {
		return 0, fmt.Errorf("count agent actions: %w", err)
	}
	return n, nil
}

// ActionsForRun returns the per-device rows belonging to one deployment,
// joined with hostnames so a detail view doesn't need a second lookup.
func (s *Store) ActionsForRun(ctx context.Context, runID string) ([]AgentActionWithHost, error) {
	const q = `
SELECT act.id, coalesce(act.run_id, ''), act.agent_id, a.hostname, act.kind, act.summary,
       act.status, act.detail, act.requested_by, act.started_at, act.finished_at
FROM agent_actions act
JOIN agents a ON a.agent_id = act.agent_id
WHERE act.run_id = $1 ORDER BY a.hostname`
	rows, err := s.pool.Query(ctx, q, runID)
	if err != nil {
		return nil, fmt.Errorf("actions for run: %w", err)
	}
	defer rows.Close()
	var out []AgentActionWithHost
	for rows.Next() {
		var a AgentActionWithHost
		if err := rows.Scan(&a.ID, &a.RunID, &a.AgentID, &a.Hostname, &a.Kind, &a.Summary,
			&a.Status, &a.Detail, &a.RequestedBy, &a.StartedAt, &a.FinishedAt); err != nil {
			return nil, fmt.Errorf("scan run action: %w", err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// AgentActionWithHost is an action carrying its device's hostname.
type AgentActionWithHost struct {
	AgentAction
	Hostname string `json:"hostname"`
}

// RunOutcomeCounts summarises a deployment's per-device results.
func (s *Store) RunOutcomeCounts(ctx context.Context, runIDs []string) (map[string]map[string]int, error) {
	out := map[string]map[string]int{}
	if len(runIDs) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
SELECT run_id, status, count(*) FROM agent_actions
WHERE run_id = ANY($1) AND run_id <> '' GROUP BY run_id, status`, runIDs)
	if err != nil {
		return nil, fmt.Errorf("run outcome counts: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var runID, status string
		var n int
		if err := rows.Scan(&runID, &status, &n); err != nil {
			return nil, fmt.Errorf("scan run outcome: %w", err)
		}
		if out[runID] == nil {
			out[runID] = map[string]int{}
		}
		out[runID][status] = n
	}
	return out, rows.Err()
}

// GetAgentAction reads one action's current state. Used by the playbook
// engine, which dispatches an asynchronous job (a patch apply acknowledges
// immediately and reports its real outcome minutes later) and then has to
// wait for the answer before deciding whether the next step still applies.
func (s *Store) GetAgentAction(ctx context.Context, id string) (*AgentAction, error) {
	var a AgentAction
	err := s.pool.QueryRow(ctx, `
SELECT id, coalesce(run_id,''), agent_id, kind, summary, status, detail, requested_by, started_at, finished_at
FROM agent_actions WHERE id = $1`, id).
		Scan(&a.ID, &a.RunID, &a.AgentID, &a.Kind, &a.Summary, &a.Status, &a.Detail,
			&a.RequestedBy, &a.StartedAt, &a.FinishedAt)
	if err != nil {
		return nil, fmt.Errorf("get agent action: %w", err)
	}
	return &a, nil
}

// RunActionKinds returns, per run, the kinds of work it dispatched: the
// agent action kinds, plus "deploy_job" for a run that queued catalog
// deploy jobs. A job held for a maintenance window has no agent action
// yet, so the jobs are what say a run like that is software.
func (s *Store) RunActionKinds(ctx context.Context, runIDs []string) (map[string][]string, error) {
	out := map[string][]string{}
	if len(runIDs) == 0 {
		return out, nil
	}
	rows, err := s.pool.Query(ctx, `
SELECT DISTINCT run_id, kind FROM agent_actions WHERE run_id = ANY($1) AND run_id <> ''
UNION
SELECT DISTINCT run_id, 'deploy_job' FROM deploy_jobs WHERE run_id = ANY($1)`, runIDs)
	if err != nil {
		return nil, fmt.Errorf("run action kinds: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var runID, kind string
		if err := rows.Scan(&runID, &kind); err != nil {
			return nil, fmt.Errorf("scan run action kind: %w", err)
		}
		out[runID] = append(out[runID], kind)
	}
	return out, rows.Err()
}
