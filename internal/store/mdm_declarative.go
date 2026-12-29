package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/mdm"
)

// Declarative management of Macs: the macOS version each is told to
// install by a deadline, and what it reported (internal/mdm/declarative.go).

const (
	// mdmForgetDDM resets a device's declarative state (mdm_devices).
	mdmForgetDDM = `ddm_on_at = NULL, ddm_status = '{}', ddm_status_at = NULL, ddm_fetched_token = '', ddm_want_token = ''`
	// mdmEndUpdate ends an update nobody withdrew or replaced: the
	// enrollment it was for is over (mdm_os_updates).
	mdmEndUpdate = `ended_at = now(), outcome = CASE WHEN noted = 'installed' THEN 'installed' ELSE 'withdrawn' END`
)

// MDMOSUpdate is a macOS version one Mac was told to install by a deadline.
type MDMOSUpdate struct {
	ID            string
	UDID          string
	TargetVersion string
	TargetBuild   string
	Deadline      string // the Mac's local time, mdm.LocalTimeLayout
	DetailsURL    string
	RequestedBy   string
	ApprovalID    string
	CreatedAt     time.Time
	Outcome       string // "" while it is in force
	EndedBy       string
	EndedAt       *time.Time
}

// Declared is the update as the protocol package takes it.
func (u *MDMOSUpdate) Declared() mdm.DeclaredUpdate {
	return mdm.DeclaredUpdate{ID: u.ID, Version: u.TargetVersion, Build: u.TargetBuild, Deadline: u.Deadline, DetailsURL: u.DetailsURL, CreatedAt: u.CreatedAt}
}

// DeclareMDMOSUpdate makes u the update its Mac is told to install, in
// place of the one before.
func (s *Store) DeclareMDMOSUpdate(ctx context.Context, u MDMOSUpdate) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// The device's row makes two requests for one Mac take turns, and an
	// enrollment that ends meanwhile leaves nothing declared.
	var enrolled bool
	err = tx.QueryRow(ctx, `SELECT enrolled FROM mdm_devices WHERE udid = $1 FOR UPDATE`, u.UDID).Scan(&enrolled)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("declare mdm os update: %w", err)
	}
	if !enrolled {
		return errors.New("this Mac is not enrolled any more")
	}
	if _, err := endMDMOSUpdate(ctx, tx, u.UDID, mdm.UpdateReplaced, u.RequestedBy); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_os_updates (id, udid, target_version, target_build, deadline, details_url, requested_by, approval_id)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`, u.ID, u.UDID, u.TargetVersion, u.TargetBuild, u.Deadline, u.DetailsURL, u.RequestedBy, u.ApprovalID); err != nil {
		return fmt.Errorf("declare mdm os update: %w", err)
	}
	d := u.Declared()
	if err := wantMDMDeclarations(ctx, tx, u.UDID, &d); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// wantMDMDeclarations records which set of declarations the Mac should have.
func wantMDMDeclarations(ctx context.Context, tx pgx.Tx, udid string, u *mdm.DeclaredUpdate) error {
	if _, err := tx.Exec(ctx, `UPDATE mdm_devices SET ddm_want_token = $2 WHERE udid = $1`, udid, mdm.Declarations(u).Token()); err != nil {
		return fmt.Errorf("want mdm declarations: %w", err)
	}
	return nil
}

func endMDMOSUpdate(ctx context.Context, tx pgx.Tx, udid, outcome, by string) (bool, error) {
	tag, err := tx.Exec(ctx, `UPDATE mdm_os_updates SET ended_at = now(), ended_by = $3,
	outcome = CASE WHEN noted = 'installed' THEN 'installed' ELSE $2 END WHERE udid = $1 AND ended_at IS NULL`, udid, outcome, by)
	if err != nil {
		return false, fmt.Errorf("end mdm os update: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// WithdrawMDMOSUpdate takes back what the Mac was told to install. It
// reports false when there was nothing.
func (s *Store) WithdrawMDMOSUpdate(ctx context.Context, udid, by string) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	// First, for its lock on the device's row (see DeclareMDMOSUpdate).
	if err := wantMDMDeclarations(ctx, tx, udid, nil); err != nil {
		return false, err
	}
	ok, err := endMDMOSUpdate(ctx, tx, udid, mdm.UpdateWithdrawn, by)
	if err != nil || !ok {
		return false, err
	}
	return ok, tx.Commit(ctx)
}

// ListMDMOSUpdates lists what a Mac was told to install, newest first; the
// first is in force when its EndedAt is nil.
func (s *Store) ListMDMOSUpdates(ctx context.Context, udid string) ([]MDMOSUpdate, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, udid, target_version, target_build, deadline, details_url, requested_by, approval_id, created_at,
	outcome, ended_by, ended_at FROM mdm_os_updates WHERE udid = $1 ORDER BY ended_at IS NULL DESC, created_at DESC LIMIT 50`, udid)
	if err != nil {
		return nil, fmt.Errorf("list mdm os updates: %w", err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (u MDMOSUpdate, err error) {
		err = row.Scan(&u.ID, &u.UDID, &u.TargetVersion, &u.TargetBuild, &u.Deadline, &u.DetailsURL, &u.RequestedBy, &u.ApprovalID, &u.CreatedAt,
			&u.Outcome, &u.EndedBy, &u.EndedAt)
		return u, err
	})
}

// CurrentMDMOSUpdate is the update a Mac is told to install, or nil.
func (s *Store) CurrentMDMOSUpdate(ctx context.Context, udid string) (*MDMOSUpdate, error) {
	list, err := s.ListMDMOSUpdates(ctx, udid)
	if err != nil || len(list) == 0 || list[0].EndedAt != nil {
		return nil, err
	}
	return &list[0], nil
}

// NoteMDMOSUpdate records an outcome of the update in force, and reports
// whether it is news, so that each is audited once.
func (s *Store) NoteMDMOSUpdate(ctx context.Context, id, outcome string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE mdm_os_updates SET noted = $2 WHERE id = $1 AND ended_at IS NULL AND noted <> $2`, id, outcome)
	if err != nil {
		return false, fmt.Errorf("note mdm os update: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// SetMDMDeclarativeOn records that a Mac answers declarative management.
func (s *Store) SetMDMDeclarativeOn(ctx context.Context, udid string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mdm_devices SET ddm_on_at = COALESCE(ddm_on_at, now()), last_seen_at = now() WHERE udid = $1`, udid)
	if err != nil {
		return fmt.Errorf("set mdm declarative on: %w", err)
	}
	return nil
}

// SetMDMFetchedToken records which set of declarations a Mac was handed.
// want is the token wanted before the set was read: unless something has
// changed since, the set handed out is the wanted one, also when a new
// version of the server words it differently.
func (s *Store) SetMDMFetchedToken(ctx context.Context, udid, token, want string) error {
	_, err := s.pool.Exec(ctx, `UPDATE mdm_devices SET ddm_fetched_token = $2,
	ddm_want_token = CASE WHEN ddm_want_token = $3 THEN $2 ELSE ddm_want_token END WHERE udid = $1`, udid, token, want)
	if err != nil {
		return fmt.Errorf("set mdm fetched token: %w", err)
	}
	return nil
}

// ErrBadStatusReport wraps what is wrong with a report the Mac sent, as
// opposed to a failure to store it.
var ErrBadStatusReport = errors.New("bad status report")

// TakeMDMStatusReport merges a status report into what is known of a Mac.
func (s *Store) TakeMDMStatusReport(ctx context.Context, udid string, data []byte) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var old mdm.DeclarativeStatus
	// Locked: a report holds only what changed, so two must not both start
	// from the same state.
	if err := tx.QueryRow(ctx, `SELECT ddm_status FROM mdm_devices WHERE udid = $1 FOR UPDATE`, udid).Scan(&old); err != nil {
		return fmt.Errorf("take mdm status report: %w", err)
	}
	st, osVersion, build, err := mdm.MergeStatus(old, data)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrBadStatusReport, err)
	}
	if _, err := tx.Exec(ctx, `UPDATE mdm_devices SET ddm_status = $2, ddm_status_at = now(),
	os_version = COALESCE(NULLIF($3, ''), os_version), build_version = COALESCE(NULLIF($4, ''), build_version) WHERE udid = $1`,
		udid, st, osVersion, build); err != nil {
		return fmt.Errorf("take mdm status report: %w", err)
	}
	return tx.Commit(ctx)
}

// LatestMDMCommand is the newest command of a type sent to a Mac, or nil.
func (s *Store) LatestMDMCommand(ctx context.Context, udid, requestType string) (*MDMCommand, error) {
	list, err := s.queryMDMCommands(ctx, ` WHERE udid = $1 AND request_type = $2 ORDER BY created_at DESC LIMIT 1`, udid, requestType)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// MDMDevicesToSync lists enrolled Macs that have not fetched the last change
// to their declarations and were not told to since `asked`.
func (s *Store) MDMDevicesToSync(ctx context.Context, asked time.Time) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT d.udid FROM mdm_devices d WHERE d.enrolled AND d.ddm_on_at IS NOT NULL
  AND d.ddm_want_token <> '' AND d.ddm_want_token <> d.ddm_fetched_token
  AND NOT EXISTS (SELECT 1 FROM mdm_commands c WHERE c.udid = d.udid AND c.request_type = $1
    AND (c.created_at > $2 OR c.state IN ('queued','sent','not_now')))
ORDER BY d.udid LIMIT 500`, mdm.CmdDeclarativeManagement, asked)
	if err != nil {
		return nil, fmt.Errorf("mdm devices to sync: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}
