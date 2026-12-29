package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// PatchProbe is an application check around patch jobs, on the endpoints
// it names and those in its groups. It always names at least one: a group
// deleted since then covers nothing, never every endpoint.
type PatchProbe struct {
	ID   string `json:"id" api:"readonly"`
	Name string `json:"name" api:"required"`
	// Kind is http or tcp.
	Kind string `json:"kind" api:"required"`
	// Target is an http or https URL, or host:port for tcp, as the endpoint
	// itself reaches it.
	Target string `json:"target" api:"required"`
	// ExpectStatus is the HTTP status that passes; 0 is any 2xx.
	ExpectStatus int `json:"expect_status"`
	// ExpectText has to appear in the first 1 MiB of the HTTP response.
	ExpectText string `json:"expect_text"`
	// AllowRemote lets the probe reach another machine. Without it only the
	// endpoint's own addresses are.
	AllowRemote bool      `json:"allow_remote"`
	Enabled     bool      `json:"enabled"`
	GroupIDs    []string  `json:"group_ids"`
	AgentIDs    []string  `json:"agent_ids"`
	CreatedBy   string    `json:"created_by" api:"readonly"`
	CreatedAt   time.Time `json:"created_at" api:"readonly"`
	UpdatedAt   time.Time `json:"updated_at" api:"readonly"`
}

const patchProbeColumns = `id, name, kind, target, expect_status, expect_text, allow_remote, enabled, group_ids, agent_ids, created_by, created_at, updated_at`

func scanPatchProbe(row interface{ Scan(...any) error }) (PatchProbe, error) {
	var p PatchProbe
	err := row.Scan(&p.ID, &p.Name, &p.Kind, &p.Target, &p.ExpectStatus, &p.ExpectText, &p.AllowRemote, &p.Enabled,
		&p.GroupIDs, &p.AgentIDs, &p.CreatedBy, &p.CreatedAt, &p.UpdatedAt)
	return p, err
}

func (s *Store) ListPatchProbes(ctx context.Context) ([]PatchProbe, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+patchProbeColumns+` FROM patch_probes ORDER BY name, id`)
	if err != nil {
		return nil, fmt.Errorf("list patch probes: %w", err)
	}
	defer rows.Close()
	out := []PatchProbe{}
	for rows.Next() {
		p, err := scanPatchProbe(rows)
		if err != nil {
			return nil, fmt.Errorf("scan patch probe: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetPatchProbe(ctx context.Context, id string) (*PatchProbe, error) {
	p, err := scanPatchProbe(s.pool.QueryRow(ctx, `SELECT `+patchProbeColumns+` FROM patch_probes WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get patch probe: %w", err)
	}
	return &p, nil
}

func (s *Store) UpsertPatchProbe(ctx context.Context, p PatchProbe) (PatchProbe, error) {
	out, err := scanPatchProbe(s.pool.QueryRow(ctx, `INSERT INTO patch_probes (`+patchProbeColumns+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,now(),now())
		ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, kind=EXCLUDED.kind, target=EXCLUDED.target,
		expect_status=EXCLUDED.expect_status, expect_text=EXCLUDED.expect_text, allow_remote=EXCLUDED.allow_remote,
		enabled=EXCLUDED.enabled, group_ids=EXCLUDED.group_ids, agent_ids=EXCLUDED.agent_ids, updated_at=now()
		RETURNING `+patchProbeColumns,
		p.ID, p.Name, p.Kind, p.Target, p.ExpectStatus, p.ExpectText, p.AllowRemote, p.Enabled, p.GroupIDs, p.AgentIDs, p.CreatedBy))
	if err != nil {
		return PatchProbe{}, fmt.Errorf("save patch probe: %w", err)
	}
	return out, nil
}

func (s *Store) DeletePatchProbe(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM patch_probes WHERE id = $1`, id); err != nil {
		return fmt.Errorf("delete patch probe: %w", err)
	}
	return nil
}

// SetActionProbes records how many application probes a patch job was sent
// with, so a result that says nothing about them reads as not checked.
func (s *Store) SetActionProbes(ctx context.Context, actionID string, n int) error {
	_, err := s.pool.Exec(ctx, `UPDATE agent_actions SET probes_sent = $2 WHERE id = $1`, actionID, n)
	return err
}

func (s *Store) ActionProbes(ctx context.Context, actionID string) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT probes_sent FROM agent_actions WHERE id = $1`, actionID).Scan(&n)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return n, err
}
