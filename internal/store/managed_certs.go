package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ManagedCert is a certificate Cert Manager keeps renewed on an endpoint.
type ManagedCert struct {
	ID            string     `json:"id" api:"readonly"`
	AgentID       string     `json:"agent_id" api:"required"`
	Hostname      string     `json:"hostname,omitempty" api:"readonly"`
	Name          string     `json:"name"`
	Names         []string   `json:"names" api:"required"`
	CertPath      string     `json:"cert_path" api:"required"`
	KeyPath       string     `json:"key_path"`
	ReloadCmd     string     `json:"reload_cmd"`
	VerifyPort    int        `json:"verify_port"`
	CA            string     `json:"ca" api:"required"` // private, acme, cloudflare_origin, adcs
	WinBind       string     `json:"win_bind"`          // Windows store: "", iis, rdp
	IISSite       string     `json:"iis_site"`
	RenewDays     int        `json:"renew_days" api:"required"` // renew this many days before expiry
	Approval      string     `json:"approval" api:"required"`   // auto, approve
	Enabled       bool       `json:"enabled"`
	State         string     `json:"state" api:"readonly"` // idle, awaiting_approval, renewing, failed
	LastRenewedAt *time.Time `json:"last_renewed_at,omitempty" api:"readonly"`
	LastAttemptAt *time.Time `json:"last_attempt_at,omitempty" api:"readonly"`
	LastDetail    string     `json:"last_detail" api:"readonly"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	// WaitingBy is who asked for the renewal that waits for the endpoint to be
	// online again, "schedule" when nobody did.
	WaitingBy string    `json:"waiting_by,omitempty" api:"readonly"`
	CreatedBy string    `json:"created_by" api:"readonly"`
	CreatedAt time.Time `json:"created_at" api:"readonly"`
}

const managedCertCols = `m.id, m.agent_id, coalesce(a.hostname, ''), m.name, m.names, m.cert_path, m.key_path, m.reload_cmd,
  m.verify_port, m.ca, m.renew_days, m.approval, m.enabled, m.state, m.last_renewed_at, m.last_attempt_at,
  m.last_detail, m.expires_at, m.created_by, m.created_at, m.win_bind, m.iis_site, m.waiting_by`

func scanManagedCert(row pgx.Row) (ManagedCert, error) {
	var m ManagedCert
	err := row.Scan(&m.ID, &m.AgentID, &m.Hostname, &m.Name, &m.Names, &m.CertPath, &m.KeyPath, &m.ReloadCmd,
		&m.VerifyPort, &m.CA, &m.RenewDays, &m.Approval, &m.Enabled, &m.State, &m.LastRenewedAt, &m.LastAttemptAt,
		&m.LastDetail, &m.ExpiresAt, &m.CreatedBy, &m.CreatedAt, &m.WinBind, &m.IISSite, &m.WaitingBy)
	return m, err
}

func (s *Store) ListManagedCerts(ctx context.Context) ([]ManagedCert, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+managedCertCols+` FROM managed_certs m LEFT JOIN agents a ON a.agent_id = m.agent_id ORDER BY m.expires_at NULLS LAST, m.name`)
	if err != nil {
		return nil, fmt.Errorf("list managed certs: %w", err)
	}
	defer rows.Close()
	out := []ManagedCert{}
	for rows.Next() {
		m, err := scanManagedCert(rows)
		if err != nil {
			return nil, fmt.Errorf("scan managed cert: %w", err)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *Store) GetManagedCert(ctx context.Context, id string) (*ManagedCert, error) {
	m, err := scanManagedCert(s.pool.QueryRow(ctx, `SELECT `+managedCertCols+` FROM managed_certs m LEFT JOIN agents a ON a.agent_id = m.agent_id WHERE m.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get managed cert: %w", err)
	}
	return &m, nil
}

// SaveManagedCert inserts or updates. A renewal waiting for the endpoint ends:
// it was asked for, and perhaps approved, for the certificate as it was.
func (s *Store) SaveManagedCert(ctx context.Context, m ManagedCert) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO managed_certs (id, agent_id, name, names, cert_path, key_path, reload_cmd, verify_port, ca, renew_days, approval, enabled, created_by, win_bind, iis_site)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
ON CONFLICT (id) DO UPDATE SET agent_id=EXCLUDED.agent_id, name=EXCLUDED.name, names=EXCLUDED.names, cert_path=EXCLUDED.cert_path,
  key_path=EXCLUDED.key_path, reload_cmd=EXCLUDED.reload_cmd, verify_port=EXCLUDED.verify_port, ca=EXCLUDED.ca,
  renew_days=EXCLUDED.renew_days, approval=EXCLUDED.approval, enabled=EXCLUDED.enabled, win_bind=EXCLUDED.win_bind,
  iis_site=EXCLUDED.iis_site, updated_at=now(), waiting_by='',
  state=CASE WHEN managed_certs.waiting_by <> '' THEN 'idle' ELSE managed_certs.state END`,
		m.ID, m.AgentID, m.Name, m.Names, m.CertPath, m.KeyPath, m.ReloadCmd, m.VerifyPort, m.CA, m.RenewDays, m.Approval, m.Enabled, m.CreatedBy, m.WinBind, m.IISSite)
	if err != nil {
		return fmt.Errorf("save managed cert: %w", err)
	}
	return nil
}

func (s *Store) DeleteManagedCert(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM managed_certs WHERE id = $1`, id)
	return err
}

// SetManagedCertState records where a renewal stands. renewed sets the
// renewal time and the new expiry; a nil expires leaves it alone.
func (s *Store) SetManagedCertState(ctx context.Context, id, state, detail string, renewed bool, expires *time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE managed_certs SET state = $2, last_detail = $3, last_attempt_at = now(), waiting_by = '',
  last_renewed_at = CASE WHEN $4 THEN now() ELSE last_renewed_at END,
  expires_at = coalesce($5, expires_at), updated_at = now() WHERE id = $1`, id, state, storableText(detail), renewed, expires)
	return err
}

// ClaimManagedCert marks a certificate as being renewed and returns it as it was
// before. It returns nil when it already is: two renewals at once install two
// certificates, and the key of one may end up beside the other. Every step
// of a renewal writes last_attempt_at, and one that wrote nothing for lost was
// cut off and does not count. With since, it is also nil when something
// happened to the certificate after that attempt, which was the last one then.
func (s *Store) ClaimManagedCert(ctx context.Context, id, detail string, lost time.Duration, since *ManagedCert) (*ManagedCert, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("claim managed cert: %w", err)
	}
	defer tx.Rollback(ctx)
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp() FROM managed_certs WHERE id = $1 FOR UPDATE`, id).Scan(&now); errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("claim managed cert: %w", err)
	}
	m, err := scanManagedCert(tx.QueryRow(ctx, `SELECT `+managedCertCols+` FROM managed_certs m LEFT JOIN agents a ON a.agent_id = m.agent_id WHERE m.id = $1`, id))
	if err != nil {
		return nil, fmt.Errorf("claim managed cert: %w", err)
	}
	if m.State == "renewing" && m.LastAttemptAt != nil && now.Sub(*m.LastAttemptAt) < lost {
		return nil, nil
	}
	if since != nil && !sameTime(m.LastAttemptAt, since.LastAttemptAt) {
		return nil, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE managed_certs SET state = 'renewing', last_detail = $2, last_attempt_at = clock_timestamp(), waiting_by = '', updated_at = now()
WHERE id = $1`, id, detail); err != nil {
		return nil, fmt.Errorf("claim managed cert: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("claim managed cert: %w", err)
	}
	return &m, nil
}

func sameTime(a, b *time.Time) bool {
	return a == nil && b == nil || a != nil && b != nil && a.Equal(*b)
}

// EndLostManagedCert records that a renewal was cut off, unless it went on or
// another one began since m was read.
func (s *Store) EndLostManagedCert(ctx context.Context, m ManagedCert, detail string) (*ManagedCert, error) {
	ended := m
	err := s.pool.QueryRow(ctx, `UPDATE managed_certs SET state = 'failed', last_detail = $2, last_attempt_at = now(), waiting_by = '', updated_at = now()
WHERE id = $1 AND state = 'renewing' AND last_attempt_at IS NOT DISTINCT FROM $3 RETURNING last_attempt_at`, m.ID, detail, m.LastAttemptAt).Scan(&ended.LastAttemptAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("end lost renewal: %w", err)
	}
	return &ended, nil
}

// AskManagedCertApproval has a certificate wait for approval, and reports false
// when something happened to it since m was read.
func (s *Store) AskManagedCertApproval(ctx context.Context, m ManagedCert, detail string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE managed_certs SET state = 'awaiting_approval', last_detail = $2, last_attempt_at = now(), waiting_by = '', updated_at = now()
WHERE id = $1 AND state <> 'renewing' AND last_attempt_at IS NOT DISTINCT FROM $3`, m.ID, detail, m.LastAttemptAt)
	if err != nil {
		return false, fmt.Errorf("ask for a renewal's approval: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// SetManagedCertWaiting records a renewal that failed because the endpoint is
// offline and is done when it is back.
func (s *Store) SetManagedCertWaiting(ctx context.Context, id, by, detail string) error {
	_, err := s.pool.Exec(ctx, `UPDATE managed_certs SET state = 'failed', last_detail = $3, last_attempt_at = now(),
  waiting_by = $2, updated_at = now() WHERE id = $1`, id, by, storableText(detail))
	return err
}

// EndManagedCertApproval takes back a request for approval that is no longer
// needed, unless the renewal was approved or changed state meanwhile.
func (s *Store) EndManagedCertApproval(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `UPDATE managed_certs SET state = 'idle', last_detail = '', updated_at = now() WHERE id = $1 AND state = 'awaiting_approval'`, id)
	return err
}

// SetManagedCertExpiry keeps the cached expiry current from discovery.
func (s *Store) SetManagedCertExpiry(ctx context.Context, id string, expires time.Time) error {
	_, err := s.pool.Exec(ctx, `UPDATE managed_certs SET expires_at = $2 WHERE id = $1 AND (expires_at IS DISTINCT FROM $2)`, id, expires)
	return err
}
