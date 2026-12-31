package store

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// IntegrityChange is one detected difference between consecutive snapshots
// of a watched file. Expected marks change that mustra itself caused —
// kept rather than hidden, so the record is complete and the list is still
// readable.
type IntegrityChange struct {
	ID             string     `json:"id"`
	AgentID        string     `json:"agent_id"`
	Hostname       string     `json:"hostname"`
	Path           string     `json:"path"`
	Kind           string     `json:"kind"`
	What           string     `json:"what"`
	Was            string     `json:"was"`
	Now            string     `json:"now"`
	Expected       bool       `json:"expected"`
	Because        string     `json:"because"`
	Labels         []string   `json:"labels"`
	DetectedAt     time.Time  `json:"detected_at"`
	AcknowledgedAt *time.Time `json:"acknowledged_at,omitempty"`
	AcknowledgedBy string     `json:"acknowledged_by,omitempty"`
}

// WatchBaseline is what an endpoint's last diffed snapshot covered.
type WatchBaseline struct {
	Revision string
	Roots    []string
}

// IntegrityUpdate is what one integrity snapshot changes besides itself.
type IntegrityUpdate struct {
	Changes []IntegrityChange
	// Baseline is set when the watched roots differ from the last snapshot's.
	Baseline *WatchBaseline
	// Cut comes with a snapshot that does not hold every watched file.
	Cut *proto.IntegrityCut
}

// IntegrityCuts returns the cut of each endpoint whose last snapshot has one,
// or of one endpoint.
func (s *Store) IntegrityCuts(ctx context.Context, agentID string) (map[string]*proto.IntegrityCut, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent_id, cut FROM agent_watch_baseline WHERE cut <> '' AND ($1 = '' OR agent_id = $1)`, agentID)
	if err != nil {
		return nil, fmt.Errorf("list integrity cuts: %w", err)
	}
	defer rows.Close()
	out := map[string]*proto.IntegrityCut{}
	for rows.Next() {
		var id, raw string
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, fmt.Errorf("scan integrity cut: %w", err)
		}
		var c proto.IntegrityCut
		if err := json.Unmarshal([]byte(raw), &c); err != nil {
			return nil, fmt.Errorf("read integrity cut: %w", err)
		}
		out[id] = &c
	}
	return out, rows.Err()
}

// RecordIntegritySnapshot stores an integrity snapshot, the changes it was
// found to hold and its watch baseline, all or none. Stored apart, a failure
// between them would record the same changes again on the retry, or replace
// the snapshot they can only be found from. stored is false when a later
// snapshot is already there, and then nothing is recorded.
func (s *Store) RecordIntegritySnapshot(ctx context.Context, agentID string, collectedAt, streamAt time.Time, data []byte, up IntegrityUpdate) (stored bool, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("begin integrity snapshot: %w", err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck // a no-op after Commit
	if stored, err = recordSensorSnapshot(ctx, tx, agentID, string(proto.SensorIntegrity), collectedAt, streamAt, data); err != nil || !stored {
		return false, err
	}
	if b := up.Baseline; b != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO agent_watch_baseline (agent_id, revision, roots, updated_at) VALUES ($1,$2,$3,now())
			ON CONFLICT (agent_id) DO UPDATE SET revision = EXCLUDED.revision, roots = EXCLUDED.roots, updated_at = now()`,
			agentID, b.Revision, nonNilStrings(b.Roots)); err != nil {
			return false, fmt.Errorf("set watch baseline: %w", err)
		}
	}
	cut := ""
	if up.Cut != nil {
		raw, err := json.Marshal(up.Cut)
		if err != nil {
			return false, fmt.Errorf("encode integrity cut: %w", err)
		}
		cut = string(raw)
	}
	// Without a cut there may be no row, and none is needed.
	if _, err := tx.Exec(ctx, `UPDATE agent_watch_baseline SET cut = $2 WHERE agent_id = $1 AND cut <> $2`, agentID, cut); err != nil {
		return false, fmt.Errorf("set integrity cut: %w", err)
	}
	if cut != "" {
		if _, err := tx.Exec(ctx, `INSERT INTO agent_watch_baseline (agent_id, cut) VALUES ($1,$2) ON CONFLICT (agent_id) DO NOTHING`, agentID, cut); err != nil {
			return false, fmt.Errorf("set integrity cut: %w", err)
		}
	}
	for _, c := range up.Changes {
		if _, err := tx.Exec(ctx, `
INSERT INTO integrity_changes (agent_id, path, kind, what, was, now_value, expected, because, labels)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`, agentID, c.Path, c.Kind, c.What, c.Was, c.Now, c.Expected, c.Because, nonNilStrings(c.Labels)); err != nil {
			return false, fmt.Errorf("insert integrity change: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("commit integrity snapshot: %w", err)
	}
	return true, nil
}

// IntegrityFilter narrows a list of changes; the zero value matches all.
type IntegrityFilter struct {
	Unexpected bool   // leave out changes a deployment or label explains
	Open       bool   // only unexpected changes nobody has acknowledged
	Search     string // part of a path, hostname or label, in any case
}

const integrityFrom = `
FROM integrity_changes c
LEFT JOIN agents a ON a.agent_id = c.agent_id
WHERE (NOT $1 OR NOT c.expected)
  AND (NOT $2 OR (NOT c.expected AND c.acknowledged_at IS NULL))
  AND ($3 = '' OR c.path ILIKE '%' || $3 || '%' OR a.hostname ILIKE '%' || $3 || '%'
    OR EXISTS (SELECT 1 FROM unnest(c.labels) l WHERE l ILIKE '%' || $3 || '%'))`

// IntegrityCounts says how much a capped list of changes leaves out.
type IntegrityCounts struct {
	Total, Unexpected, Matching int
}

// CountIntegrityChanges counts every recorded change, and those f matches.
func (s *Store) CountIntegrityChanges(ctx context.Context, f IntegrityFilter) (IntegrityCounts, error) {
	var n IntegrityCounts
	if err := s.pool.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE NOT expected) FROM integrity_changes`).
		Scan(&n.Total, &n.Unexpected); err != nil {
		return n, fmt.Errorf("count integrity changes: %w", err)
	}
	if f == (IntegrityFilter{}) {
		n.Matching = n.Total
		return n, nil
	}
	if err := s.pool.QueryRow(ctx, `SELECT count(*)`+integrityFrom, f.Unexpected, f.Open, escapeLike(f.Search)).Scan(&n.Matching); err != nil {
		return n, fmt.Errorf("count matching integrity changes: %w", err)
	}
	return n, nil
}

func (s *Store) ListIntegrityChanges(ctx context.Context, limit int) ([]IntegrityChange, error) {
	return s.FilterIntegrityChanges(ctx, IntegrityFilter{}, limit)
}

// FilterIntegrityChanges lists the newest changes f matches.
func (s *Store) FilterIntegrityChanges(ctx context.Context, f IntegrityFilter, limit int) ([]IntegrityChange, error) {
	rows, err := s.pool.Query(ctx, `
SELECT c.id, c.agent_id, coalesce(a.hostname, ''), c.path, c.kind, c.what,
       c.was, c.now_value, c.expected, c.because, c.labels, c.detected_at, c.acknowledged_at, c.acknowledged_by`+
		integrityFrom+`
ORDER BY c.detected_at DESC, c.id DESC LIMIT $4`, f.Unexpected, f.Open, escapeLike(f.Search), limit)
	if err != nil {
		return nil, fmt.Errorf("list integrity changes: %w", err)
	}
	defer rows.Close()
	var out []IntegrityChange
	for rows.Next() {
		var c IntegrityChange
		if err := rows.Scan(&c.ID, &c.AgentID, &c.Hostname, &c.Path, &c.Kind, &c.What,
			&c.Was, &c.Now, &c.Expected, &c.Because, &c.Labels, &c.DetectedAt, &c.AcknowledgedAt, &c.AcknowledgedBy); err != nil {
			return nil, fmt.Errorf("scan integrity change: %w", err)
		}
		if c.Labels == nil {
			c.Labels = []string{}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Criticality is how much an endpoint matters. It scales that endpoint's
// risk score, because the same vulnerability on a domain controller and on
// a spare laptop are not the same finding.
func (s *Store) ListCriticality(ctx context.Context) (map[string]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent_id, level FROM agent_criticality`)
	if err != nil {
		return nil, fmt.Errorf("list criticality: %w", err)
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, level string
		if err := rows.Scan(&id, &level); err != nil {
			return nil, fmt.Errorf("scan criticality: %w", err)
		}
		out[id] = level
	}
	return out, rows.Err()
}

// SetCriticality returns ErrUnknownAgent when no endpoint has agentID.
// The insert selects from agents rather than leaving the check to the
// foreign key, so a mistyped ID is told apart from a failed write.
func (s *Store) SetCriticality(ctx context.Context, agentID, level string) error {
	tag, err := s.pool.Exec(ctx, `
INSERT INTO agent_criticality (agent_id, level)
SELECT agent_id, $2::text FROM agents WHERE agent_id = $1
ON CONFLICT (agent_id) DO UPDATE SET level = EXCLUDED.level, updated_at = now()`, agentID, level)
	if err != nil {
		return fmt.Errorf("set criticality: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("set criticality for %q: %w", agentID, ErrUnknownAgent)
	}
	return nil
}
