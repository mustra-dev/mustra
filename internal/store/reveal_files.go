package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// RevealLabel is an operator's classification of a file a finding names. It
// belongs to the file's content: it is kept across scans while the hash is the
// same and dropped when a scan reports another one.
type RevealLabel struct {
	AgentID string    `json:"agent_id"`
	Path    string    `json:"path"`
	SHA256  string    `json:"sha256"`
	Label   string    `json:"label"`
	Note    string    `json:"note,omitempty"`
	SetBy   string    `json:"set_by"`
	SetAt   time.Time `json:"set_at"`
}

// SetRevealLabel stores a label, or removes it when Label is empty.
func (s *Store) SetRevealLabel(ctx context.Context, l RevealLabel) (RevealLabel, error) {
	if l.Label == "" {
		_, err := s.pool.Exec(ctx, `DELETE FROM reveal_labels WHERE agent_id = $1 AND path = $2`, l.AgentID, l.Path)
		return l, err
	}
	err := s.pool.QueryRow(ctx, `INSERT INTO reveal_labels (agent_id, path, sha256, label, note, set_by) VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (agent_id, path) DO UPDATE SET sha256=EXCLUDED.sha256, label=EXCLUDED.label, note=EXCLUDED.note,
		set_by=EXCLUDED.set_by, set_at=now(), seen_at=now() RETURNING set_at`,
		l.AgentID, l.Path, l.SHA256, l.Label, l.Note, l.SetBy).Scan(&l.SetAt)
	if err != nil {
		return l, fmt.Errorf("set reveal label: %w", err)
	}
	return l, nil
}

// RevealFindingHashes are the hashes findings have recorded for one file, ""
// among them for a finding from an agent that reported none. Empty when no
// finding names the file.
func (s *Store) RevealFindingHashes(ctx context.Context, agentID, path string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT sha256 FROM reveal_matches WHERE agent_id = $1 AND path = $2`, agentID, path)
	if err != nil {
		return nil, fmt.Errorf("reveal finding hashes: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// RevealFindingSize is the size in bytes of a file as it was found with this
// content, 0 when nothing says.
func (s *Store) RevealFindingSize(ctx context.Context, agentID, path, sum string) (int64, error) {
	var size int64
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(max(size), 0) FROM reveal_matches WHERE agent_id = $1 AND path = $2 AND sha256 = $3`,
		agentID, path, sum).Scan(&size)
	if err != nil {
		return 0, fmt.Errorf("reveal finding size: %w", err)
	}
	return size, nil
}

// The states of a RevealFileAction. Only the endpoint's own report makes one
// done or failed after it was sent.
const (
	RevealFileStarted   = "started"
	RevealFileDelivered = "delivered" // a notification the endpoint has shown, not yet answered
	RevealFileDone      = "done"
	RevealFileFailed    = "failed"
	RevealFileNoAnswer  = "no_answer" // the endpoint did not reply; it may still report
)

// RevealFileAction is something done, or asked for, to a file a finding named.
type RevealFileAction struct {
	ID       string `json:"id"`
	RunID    string `json:"run_id"`
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname,omitempty"`
	Action   string `json:"action"` // quarantine | delete | notify | restore | discard
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	// FileID names the quarantined copy, for quarantine, restore and discard.
	FileID string `json:"file_id,omitempty"`
	State  string `json:"state"` // started | delivered | done | failed | no_answer
	// Detail is the outcome in the endpoint's words.
	Detail      string     `json:"detail,omitempty"`
	RequestedBy string     `json:"requested_by"`
	RequestedAt time.Time  `json:"requested_at"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	// InQuarantine marks the quarantine whose file is still there.
	InQuarantine bool `json:"in_quarantine"`
}

// revealInQuarantine is the condition on reveal_file_actions f.
const revealInQuarantine = `(f.action = 'quarantine' AND f.state = 'done' AND NOT EXISTS (
	SELECT 1 FROM reveal_file_actions l WHERE l.agent_id = f.agent_id AND l.file_id = f.file_id AND l.action IN ('restore', 'discard') AND l.state = 'done'))`

const revealFileActionColumns = `f.id, f.run_id, f.agent_id, coalesce(a.hostname, ''), f.action, f.path, f.sha256, f.file_id, f.state, f.detail,
	f.requested_by, f.requested_at, f.finished_at, ` + revealInQuarantine

func scanRevealFileAction(row pgx.CollectableRow) (RevealFileAction, error) {
	var f RevealFileAction
	err := row.Scan(&f.ID, &f.RunID, &f.AgentID, &f.Hostname, &f.Action, &f.Path, &f.SHA256, &f.FileID, &f.State, &f.Detail,
		&f.RequestedBy, &f.RequestedAt, &f.FinishedAt, &f.InQuarantine)
	return f, err
}

// StartRevealFileAction records an action before it is sent. It reports false,
// recording nothing, while another one on the same file is unfinished; one
// unanswered for longer than stale no longer counts.
func (s *Store) StartRevealFileAction(ctx context.Context, f RevealFileAction, stale time.Duration) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	// Two requests at once must see each other.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 178))`, f.AgentID+"\n"+f.Path); err != nil {
		return false, fmt.Errorf("start reveal file action: %w", err)
	}
	tag, err := tx.Exec(ctx, `INSERT INTO reveal_file_actions (id, run_id, agent_id, action, path, sha256, file_id, state, requested_by)
		SELECT $1,$2,$3,$4,$5,$6,$7,'started',$8 WHERE NOT EXISTS (
			SELECT 1 FROM reveal_file_actions WHERE agent_id = $3 AND path = $5 AND state = 'started' AND requested_at > now() - make_interval(secs => $9))`,
		f.ID, f.RunID, f.AgentID, f.Action, f.Path, f.SHA256, f.FileID, f.RequestedBy, stale.Seconds())
	if err != nil {
		return false, fmt.Errorf("start reveal file action: %w", err)
	}
	return tag.RowsAffected() > 0, tx.Commit(ctx)
}

// FinishRevealFileAction records an outcome and returns the action, or nil if
// that endpoint has no such one. A file that was quarantined or deleted is no
// longer a finding.
func (s *Store) FinishRevealFileAction(ctx context.Context, agentID, id, state, detail string) (*RevealFileAction, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx, `WITH f AS (UPDATE reveal_file_actions SET state = $3, detail = $4, finished_at = now()
		WHERE id = $1 AND agent_id = $2 RETURNING *) SELECT `+revealFileActionColumns+` FROM f LEFT JOIN agents a ON a.agent_id = f.agent_id`, id, agentID, state, detail)
	if err != nil {
		return nil, fmt.Errorf("finish reveal file action: %w", err)
	}
	f, err := pgx.CollectExactlyOneRow(rows, scanRevealFileAction)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("finish reveal file action: %w", err)
	}
	if state == RevealFileDone && (f.Action == "quarantine" || f.Action == "delete") {
		if _, err := tx.Exec(ctx, `DELETE FROM reveal_matches WHERE agent_id = $1 AND path = $2 AND sha256 = $3`, f.AgentID, f.Path, f.SHA256); err != nil {
			return nil, fmt.Errorf("retire reveal finding: %w", err)
		}
	}
	return &f, tx.Commit(ctx)
}

// ListRevealFileActions is every file in quarantine and the latest other
// actions, newest first. scope, unless nil, is the endpoints the reader may
// see.
func (s *Store) ListRevealFileActions(ctx context.Context, scope []string) ([]RevealFileAction, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+revealFileActionColumns+` FROM reveal_file_actions f LEFT JOIN agents a ON a.agent_id = f.agent_id
		WHERE ($1::text[] IS NULL OR f.agent_id = ANY($1)) AND (`+revealInQuarantine+` OR f.id IN (SELECT id FROM reveal_file_actions
			WHERE $1::text[] IS NULL OR agent_id = ANY($1) ORDER BY requested_at DESC LIMIT 1000))
		ORDER BY f.requested_at DESC`, scope)
	if err != nil {
		return nil, fmt.Errorf("list reveal file actions: %w", err)
	}
	return pgx.CollectRows(rows, scanRevealFileAction)
}

// GetRevealQuarantined is the file in an endpoint's quarantine with that id,
// or nil.
func (s *Store) GetRevealQuarantined(ctx context.Context, agentID, fileID string) (*RevealFileAction, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+revealFileActionColumns+` FROM reveal_file_actions f LEFT JOIN agents a ON a.agent_id = f.agent_id
		WHERE f.agent_id = $1 AND f.file_id = $2 AND `+revealInQuarantine, agentID, fileID)
	if err != nil {
		return nil, fmt.Errorf("get quarantined file: %w", err)
	}
	f, err := pgx.CollectExactlyOneRow(rows, scanRevealFileAction)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get quarantined file: %w", err)
	}
	return &f, nil
}

// PurgeRevealFiles forgets labels of files no scan has reported for a while
// and old actions, except those whose file is still in quarantine: this is the
// only record of where it is. A file in quarantine keeps its label too.
func (s *Store) PurgeRevealFiles(ctx context.Context, olderThan time.Duration) error {
	secs := olderThan.Seconds()
	if _, err := s.pool.Exec(ctx, `DELETE FROM reveal_labels b WHERE seen_at < now() - make_interval(secs => $1)
		AND NOT EXISTS (SELECT 1 FROM reveal_matches m WHERE m.agent_id = b.agent_id AND m.path = b.path AND m.sha256 = b.sha256)
		AND NOT EXISTS (SELECT 1 FROM reveal_file_actions f WHERE f.agent_id = b.agent_id AND f.path = b.path AND `+revealInQuarantine+`)`, secs); err != nil {
		return fmt.Errorf("purge reveal labels: %w", err)
	}
	// A quarantine that ended is kept as long as the action that ended it,
	// or deleting that one alone would bring it back.
	if _, err := s.pool.Exec(ctx, `DELETE FROM reveal_file_actions f WHERE requested_at < now() - make_interval(secs => $1)
		AND NOT `+revealInQuarantine+` AND NOT EXISTS (SELECT 1 FROM reveal_file_actions q WHERE q.agent_id = f.agent_id AND q.file_id = f.file_id
			AND f.file_id <> '' AND q.requested_at >= now() - make_interval(secs => $1))`, secs); err != nil {
		return fmt.Errorf("purge reveal file actions: %w", err)
	}
	return nil
}

// DeliveredRevealFileAction marks a notification the endpoint has shown,
// unless the person has answered it already.
func (s *Store) DeliveredRevealFileAction(ctx context.Context, agentID, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE reveal_file_actions SET state = 'delivered' WHERE id = $1 AND agent_id = $2 AND state = 'started'`, id, agentID)
	return err
}
