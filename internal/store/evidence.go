package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Forensic evidence records and their chain of custody. The bytes live on
// disk beside the server (internal/server/evidence_store.go); these rows
// say who asked for them, why, what arrived with which hash, and everyone
// who has had them since.

// Evidence states.
const (
	EvidencePending    = "pending"
	EvidenceCollecting = "collecting"
	EvidenceUploading  = "uploading"
	EvidenceUploaded   = "uploaded"
	EvidenceFailed     = "failed"
	EvidenceDeleted    = "deleted"
	EvidenceExpired    = "expired"
)

// Evidence is one collection from one endpoint.
type Evidence struct {
	ID          string   `json:"id"`
	AgentID     string   `json:"agent_id"`
	Hostname    string   `json:"hostname"`
	Kind        string   `json:"kind"`
	Paths       []string `json:"paths"`
	PID         int32    `json:"pid,omitempty"`
	ProcessName string   `json:"process_name,omitempty"`
	// Reason is the case note the requester gave.
	Reason      string    `json:"reason"`
	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
	RunID       string    `json:"run_id,omitempty"`
	ActionID    string    `json:"action_id,omitempty"`
	TokenHash   string    `json:"-"`
	MaxBytes    int64     `json:"max_bytes"`
	// State is pending, collecting, uploading, uploaded, failed, deleted
	// or expired; Failure says why a failed one failed.
	State         string          `json:"state"`
	Failure       string          `json:"failure,omitempty"`
	FileName      string          `json:"file_name,omitempty"`
	SizeBytes     int64           `json:"size_bytes"`
	ReceivedBytes int64           `json:"received_bytes"`
	SHA256Agent   string          `json:"sha256_agent,omitempty"`
	SHA256Server  string          `json:"sha256_server,omitempty"`
	Manifest      json.RawMessage `json:"manifest,omitempty"`
	UploadedAt    *time.Time      `json:"uploaded_at,omitempty"`
	DeletedAt     *time.Time      `json:"deleted_at,omitempty"`
	DeletedBy     string          `json:"deleted_by,omitempty"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// EvidenceEvent is one entry in an item's chain of custody.
type EvidenceEvent struct {
	At       time.Time `json:"at"`
	Actor    string    `json:"actor"`
	Event    string    `json:"event"`
	Detail   string    `json:"detail,omitempty"`
	SourceIP string    `json:"source_ip,omitempty"`
}

const evidenceColumns = `id, agent_id, hostname, kind, paths, pid, process_name, reason, requested_by, requested_at,
	run_id, action_id, token_hash, max_bytes, state, failure, file_name, size_bytes, received_bytes,
	sha256_agent, sha256_server, manifest, uploaded_at, deleted_at, deleted_by, updated_at`

func scanEvidence(row pgx.Row) (*Evidence, error) {
	var e Evidence
	var manifest []byte
	if err := row.Scan(&e.ID, &e.AgentID, &e.Hostname, &e.Kind, &e.Paths, &e.PID, &e.ProcessName, &e.Reason,
		&e.RequestedBy, &e.RequestedAt, &e.RunID, &e.ActionID, &e.TokenHash, &e.MaxBytes, &e.State, &e.Failure,
		&e.FileName, &e.SizeBytes, &e.ReceivedBytes, &e.SHA256Agent, &e.SHA256Server, &manifest,
		&e.UploadedAt, &e.DeletedAt, &e.DeletedBy, &e.UpdatedAt); err != nil {
		return nil, err
	}
	if len(manifest) > 0 {
		e.Manifest = manifest
	}
	if e.Paths == nil {
		e.Paths = []string{}
	}
	return &e, nil
}

// CreateEvidence records a request, with its first custody entry.
func (s *Store) CreateEvidence(ctx context.Context, e Evidence, sourceIP string) error {
	if e.Paths == nil {
		e.Paths = []string{}
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `INSERT INTO evidence (id, agent_id, hostname, kind, paths, pid, process_name, reason,
		requested_by, run_id, action_id, token_hash, max_bytes, state)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
		e.ID, e.AgentID, e.Hostname, e.Kind, e.Paths, e.PID, e.ProcessName, e.Reason, e.RequestedBy,
		e.RunID, e.ActionID, e.TokenHash, e.MaxBytes, EvidencePending); err != nil {
		return fmt.Errorf("record evidence request: %w", err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO evidence_events (evidence_id, actor, event, detail, source_ip) VALUES ($1,$2,'requested',$3,$4)`,
		e.ID, e.RequestedBy, e.Reason, sourceIP); err != nil {
		return fmt.Errorf("record custody: %w", err)
	}
	return tx.Commit(ctx)
}

// AddEvidenceEvent appends to an item's chain of custody.
func (s *Store) AddEvidenceEvent(ctx context.Context, id, actor, event, detail, sourceIP string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO evidence_events (evidence_id, actor, event, detail, source_ip) VALUES ($1,$2,$3,$4,$5)`,
		id, actor, event, detail, sourceIP)
	if err != nil {
		return fmt.Errorf("record custody: %w", err)
	}
	return nil
}

// AddEvidenceEvents records one event on several items, or on none of them.
func (s *Store) AddEvidenceEvents(ctx context.Context, ids []string, actor, event, detail, sourceIP string) error {
	// Joined to evidence: a backup may carry an item whose record is gone.
	_, err := s.pool.Exec(ctx, `INSERT INTO evidence_events (evidence_id, actor, event, detail, source_ip)
		SELECT id, $2, $3, $4, $5 FROM evidence WHERE id = ANY($1)`, ids, actor, event, detail, sourceIP)
	if err != nil {
		return fmt.Errorf("record custody: %w", err)
	}
	return nil
}

// EvidenceFile is a stored item's file: its name is its ID.
type EvidenceFile struct {
	ID     string `json:"id"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// UploadedEvidence lists every item whose file the server holds.
func (s *Store) UploadedEvidence(ctx context.Context) ([]EvidenceFile, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, sha256_server, size_bytes FROM evidence WHERE state = 'uploaded' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[EvidenceFile])
}

func (s *Store) GetEvidence(ctx context.Context, id string) (*Evidence, error) {
	e, err := scanEvidence(s.pool.QueryRow(ctx, `SELECT `+evidenceColumns+` FROM evidence WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get evidence: %w", err)
	}
	return e, nil
}

// GetEvidenceByAction finds the record an action result belongs to.
func (s *Store) GetEvidenceByAction(ctx context.Context, agentID, actionID string) (*Evidence, error) {
	e, err := scanEvidence(s.pool.QueryRow(ctx, `SELECT `+evidenceColumns+` FROM evidence WHERE agent_id = $1 AND action_id = $2`, agentID, actionID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get evidence: %w", err)
	}
	return e, nil
}

// ListEvidence returns the newest first, optionally for one endpoint.
// ListEvidence is the newest evidence of one endpoint, or with no agentID of
// all. scope, unless nil, is the endpoints the reader may see: it is applied
// before the limit, or other endpoints' items would use it up.
func (s *Store) ListEvidence(ctx context.Context, agentID string, scope []string, limit int) ([]Evidence, error) {
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	rows, err := s.pool.Query(ctx, `SELECT `+evidenceColumns+` FROM evidence WHERE ($1 = '' OR agent_id = $1)
		AND ($2::text[] IS NULL OR agent_id = ANY($2)) ORDER BY requested_at DESC LIMIT $3`, agentID, scope, limit)
	if err != nil {
		return nil, fmt.Errorf("list evidence: %w", err)
	}
	defer rows.Close()
	out := []Evidence{}
	for rows.Next() {
		e, err := scanEvidence(rows)
		if err != nil {
			return nil, fmt.Errorf("scan evidence: %w", err)
		}
		out = append(out, *e)
	}
	return out, rows.Err()
}

func (s *Store) ListEvidenceEvents(ctx context.Context, id string) ([]EvidenceEvent, error) {
	rows, err := s.pool.Query(ctx, `SELECT at, actor, event, detail, source_ip FROM evidence_events WHERE evidence_id = $1 ORDER BY at, id`, id)
	if err != nil {
		return nil, fmt.Errorf("list custody: %w", err)
	}
	defer rows.Close()
	out := []EvidenceEvent{}
	for rows.Next() {
		var e EvidenceEvent
		if err := rows.Scan(&e.At, &e.Actor, &e.Event, &e.Detail, &e.SourceIP); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// SetEvidenceState moves an item to state, only from one of the states in
// from (none means any), and reports whether it moved. failure is kept
// for a failed item and cleared otherwise.
func (s *Store) SetEvidenceState(ctx context.Context, id, state, failure string, from ...string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE evidence SET state = $2, failure = $3, updated_at = now()
		WHERE id = $1 AND (COALESCE(cardinality($4::text[]), 0) = 0 OR state = ANY($4))`, id, state, failureText(failure, 4000), from)
	if err != nil {
		return false, fmt.Errorf("set evidence state: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// BeginEvidenceUpload records what the endpoint declared it is sending.
func (s *Store) BeginEvidenceUpload(ctx context.Context, id, name string, size int64, sha string, manifest []byte) error {
	_, err := s.pool.Exec(ctx, `UPDATE evidence SET state = 'uploading', file_name = $2, size_bytes = $3, sha256_agent = $4,
		manifest = $5, updated_at = now() WHERE id = $1`, id, name, size, sha, manifest)
	if err != nil {
		return fmt.Errorf("begin evidence upload: %w", err)
	}
	return nil
}

func (s *Store) SetEvidenceReceived(ctx context.Context, id string, received int64) error {
	_, err := s.pool.Exec(ctx, `UPDATE evidence SET received_bytes = $2, updated_at = now() WHERE id = $1`, id, received)
	return err
}

// FinishEvidenceUpload marks an item uploaded with the server's own hash.
func (s *Store) FinishEvidenceUpload(ctx context.Context, id, sha string, size int64) error {
	_, err := s.pool.Exec(ctx, `UPDATE evidence SET state = 'uploaded', sha256_server = $2, received_bytes = $3,
		failure = '', uploaded_at = now(), updated_at = now() WHERE id = $1`, id, sha, size)
	if err != nil {
		return fmt.Errorf("finish evidence upload: %w", err)
	}
	return nil
}

// MarkEvidenceRemoved records the bytes gone (deleted by a person, or
// expired), keeping the record.
func (s *Store) MarkEvidenceRemoved(ctx context.Context, id, state, by string) error {
	_, err := s.pool.Exec(ctx, `UPDATE evidence SET state = $2, deleted_at = now(), deleted_by = $3, updated_at = now() WHERE id = $1`,
		id, state, by)
	if err != nil {
		return fmt.Errorf("remove evidence: %w", err)
	}
	return nil
}

// EvidenceStoredBytes is what the stored and in-flight evidence takes up
// or has declared it will: what the quota is measured against.
func (s *Store) EvidenceStoredBytes(ctx context.Context, exceptID string) (int64, error) {
	var n int64
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(sum(size_bytes), 0) FROM evidence
		WHERE state IN ('uploaded', 'uploading') AND id <> $1`, exceptID).Scan(&n)
	return n, err
}

// ExpiredEvidence lists uploaded items older than the cutoff.
func (s *Store) ExpiredEvidence(ctx context.Context, before time.Time) ([]string, error) {
	return s.evidenceIDs(ctx, `SELECT id FROM evidence WHERE state = 'uploaded' AND uploaded_at < $1`, before)
}

// StalledEvidence lists items still waiting on the endpoint whose last
// progress is older than the cutoff.
func (s *Store) StalledEvidence(ctx context.Context, before time.Time) ([]string, error) {
	return s.evidenceIDs(ctx, `SELECT id FROM evidence WHERE state IN ('pending', 'collecting', 'uploading') AND updated_at < $1`, before)
}

func (s *Store) evidenceIDs(ctx context.Context, q string, arg any) ([]string, error) {
	rows, err := s.pool.Query(ctx, q, arg)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}
