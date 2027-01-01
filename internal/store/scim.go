package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// This file holds the store operations the SCIM provisioning endpoint
// needs: creating/updating/deleting users and groups by the IdP's
// external_id, and a minimal single-clause equality filter — the only
// filter shape a SCIM client typically sends when checking "does this
// user/group already exist" before creating one.

// CreateSCIMUser inserts a user provisioned by an IdP over SCIM. externalId
// is optional in SCIM: a missing one is stored as NULL, because external IDs
// are unique and a second user without one would be refused.
func (s *Store) CreateSCIMUser(ctx context.Context, id, externalID, username, email, displayName string, active bool) (*User, error) {
	const q = `
INSERT INTO users (id, username, email, display_name, source, external_id, active, updated_at)
VALUES ($1, $2, $3, $4, 'scim', NULLIF($5, ''), $6, now())
RETURNING ` + userColumns
	u, err := s.createUser(ctx, username, q, id, username, email, displayName, externalID, active)
	if err != nil {
		return nil, fmt.Errorf("create scim user: %w", nameTaken(err))
	}
	return u, nil
}

// createUser runs the insert of a new account, and leaves what an earlier one
// with the same name had with that one.
func (s *Store) createUser(ctx context.Context, username, insert string, args ...any) (*User, error) {
	if ReservedUsername(username) {
		return nil, ErrNameReserved
	}
	var u *User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if u, err = scanUser(tx.QueryRow(ctx, insert, args...)); err != nil {
			return err
		}
		return releaseName(ctx, tx, username)
	})
	if err != nil {
		return nil, err
	}
	return u, nil
}

// ErrNameTaken is a user or group name, or external ID, that another
// already has.
var ErrNameTaken = errors.New("that name or external ID is already in use")

func nameTaken(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return fmt.Errorf("%w: %w", ErrNameTaken, err)
	}
	return err
}

// ReplaceSCIMUser overwrites a SCIM-provisioned user's attributes (PUT).
// An external ID left out is kept: it is what later requests find the account
// by.
func (s *Store) ReplaceSCIMUser(ctx context.Context, id, externalID, username, email, displayName string, active bool) (*User, error) {
	const q = `
UPDATE users SET username = $2, email = $3, display_name = $4, active = $5,
  external_id = COALESCE(NULLIF($6, ''), external_id), updated_at = now()
WHERE id = $1 AND source = 'scim' AND NOT is_admin
RETURNING ` + userColumns
	u, err := s.saveSCIMUser(ctx, q, id, username, email, displayName, active, externalID)
	if err != nil {
		return nil, fmt.Errorf("replace scim user: %w", err)
	}
	return u, nil
}

// SCIMUserChange is what a SCIM PATCH changes; nil leaves it as it is.
type SCIMUserChange struct {
	Username, Email, DisplayName, ExternalID *string
	Active                                   *bool
}

// ChangeSCIMUser applies a PATCH to a SCIM-provisioned user, all of it or
// nothing.
func (s *Store) ChangeSCIMUser(ctx context.Context, id string, c SCIMUserChange) (*User, error) {
	u, err := s.saveSCIMUser(ctx, `
UPDATE users SET username = COALESCE($2, username), email = COALESCE($3, email),
  display_name = COALESCE($4, display_name),
  external_id = CASE WHEN $5::text IS NULL THEN external_id ELSE NULLIF($5, '') END,
  active = COALESCE($6, active), updated_at = now()
WHERE id = $1 AND source = 'scim' AND NOT is_admin
RETURNING `+userColumns, id, c.Username, c.Email, c.DisplayName, c.ExternalID, c.Active)
	if err != nil {
		return nil, fmt.Errorf("change scim user: %w", err)
	}
	return u, nil
}

// saveSCIMUser runs an update of one user. When it renames them, what is
// theirs by name follows. It answers nil when no such SCIM user exists.
func (s *Store) saveSCIMUser(ctx context.Context, update, id string, args ...any) (*User, error) {
	var u *User
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var before string
		if err := tx.QueryRow(ctx, `SELECT username FROM users WHERE id = $1 FOR UPDATE`, id).Scan(&before); err != nil {
			return err
		}
		var err error
		if u, err = scanUser(tx.QueryRow(ctx, update, append([]any{id}, args...)...)); err != nil {
			return nameTaken(err)
		}
		if u.Username == before {
			return nil
		}
		if ReservedUsername(u.Username) {
			return ErrNameReserved
		}
		if err := releaseName(ctx, tx, u.Username); err != nil {
			return err
		}
		return renameOwner(ctx, tx, before, u.Username)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return u, nil
}

// ownedByName is where a username says whose something is, or as whom it
// runs. Columns that only record who did something keep the name they had
// then.
var ownedByName = []struct{ table, column string }{
	{"approval_requests", "requested_by"},
	{"dashboards", "created_by"},
	{"device_replacements", "requested_by"},
	{"enforce_policies", "quarantine_by"},
	{"jump_grants", "requested_by"},
	{"mdm_update_policies", "updated_by"},
	{"network_surveys", "created_by"},
	{"patch_schedules", "created_by"},
	{"playbook_run_pauses", "requested_by"},
	{"playbook_triggers", "created_by"},
	{"playbooks", "created_by"},
	{"playbooks", "updated_by"},
	{"reveal_rules", "created_by"},
	{"ring_rollouts", "created_by"},
	{"saved_questions", "created_by"},
	{"scheduled_actions", "created_by"},
	{"triage_items", "assignee"},
	{"yara_schedules", "created_by"},
}

// renameOwner gives what belongs to one username to another.
func renameOwner(ctx context.Context, tx pgx.Tx, from, to string) error {
	_, err := moveOwner(ctx, tx, from, to)
	return err
}

// builtinOwner is who the dashboards that come with the server belong to.
const builtinOwner = "mustra"

// moveOwner is renameOwner, and says how many records it changed by table.
func moveOwner(ctx context.Context, tx pgx.Tx, from, to string) (map[string]int64, error) {
	moved := map[string]int64{}
	for _, o := range ownedByName {
		if from == builtinOwner && o.table == "dashboards" {
			continue
		}
		tag, err := tx.Exec(ctx, `UPDATE `+o.table+` SET `+o.column+` = $2 WHERE `+o.column+` = $1`, from, to)
		if err != nil {
			return nil, fmt.Errorf("rename the owner in %s: %w", o.table, err)
		}
		if tag.RowsAffected() > 0 {
			moved[o.table] += tag.RowsAffected()
		}
	}
	tag, err := tx.Exec(ctx, `UPDATE playbook_finding_runs SET authors = array_replace(authors, $1, $2) WHERE $1 = ANY(authors)`, from, to)
	if err != nil {
		return nil, fmt.Errorf("rename the owner in playbook_finding_runs: %w", err)
	}
	if tag.RowsAffected() > 0 {
		moved["playbook_finding_runs"] = tag.RowsAffected()
	}
	return moved, nil
}

// SetUserActive enables or disables an account of any kind.
func (s *Store) SetUserActive(ctx context.Context, id string, active bool) (*User, error) {
	const q = `UPDATE users SET active = $2, updated_at = now() WHERE id = $1 RETURNING ` + userColumns
	row := s.pool.QueryRow(ctx, q, id, active)
	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("set user active: %w", err)
	}
	return u, nil
}

// DeleteUser removes a user outright (SCIM DELETE). Cascades to their
// sessions and group memberships.
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM users WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete user: %w", err)
	}
	return nil
}

// FindUserByExternalID looks up a SCIM- or OIDC-provisioned user by the
// IdP's external_id.
func (s *Store) FindUserByExternalID(ctx context.Context, externalID string) (*User, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE external_id = $1`, externalID)
	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("find user by external id: %w", err)
	}
	return u, nil
}

// FindUserByUsernameFold returns the account with this name, whatever its
// letter case: userName has none in SCIM (RFC 7643, 4.1.1). The account
// spelled exactly this way comes first.
func (s *Store) FindUserByUsernameFold(ctx context.Context, username string) (*User, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+userColumns+` FROM users WHERE lower(username) = lower($1)
ORDER BY username <> $1, created_at LIMIT 1`, username)
	u, err := scanUser(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("find user by name: %w", err)
	}
	return u, nil
}

// ListSCIMUsers returns a page of the users SCIM manages and how many there
// are. attr is "userName", "externalId" or empty for all of them.
func (s *Store) ListSCIMUsers(ctx context.Context, attr, value string, offset, count int) ([]User, int, error) {
	const where = ` FROM users WHERE source = 'scim'
AND ($1 <> 'userName' OR lower(username) = lower($2)) AND ($1 <> 'externalId' OR external_id = $2)`
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*)`+where, attr, value).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count scim users: %w", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT `+userColumns+where+` ORDER BY username LIMIT $3 OFFSET $4`, attr, value, count, offset)
	if err != nil {
		return nil, 0, fmt.Errorf("list scim users: %w", err)
	}
	return scanUsers(rows, total)
}

func scanUsers(rows pgx.Rows, total int) ([]User, int, error) {
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("scan user row: %w", err)
		}
		out = append(out, *u)
	}
	return out, total, rows.Err()
}

// --- Groups ---

// Group is a SCIM-provisioned group used to mirror IdP group membership.
// Slice 1 doesn't yet gate any feature by group membership — see
// docs/ROADMAP.md — but the provisioning target needs to exist for an IdP's
// SCIM sync to succeed.
type Group struct {
	ID          string
	DisplayName string
	ExternalID  string
	CreatedAt   time.Time
	UpdatedAt   time.Time
	MemberIDs   []string
	// SCIMManaged marks a group SCIM provisioned. SCIM may change only
	// these; a group created in the console is not the IdP's to edit.
	SCIMManaged bool
}

func scanGroup(row pgx.Row) (*Group, error) {
	var g Group
	var externalID *string
	if err := row.Scan(&g.ID, &g.DisplayName, &externalID, &g.CreatedAt, &g.UpdatedAt, &g.SCIMManaged); err != nil {
		return nil, err
	}
	if externalID != nil {
		g.ExternalID = *externalID
	}
	return &g, nil
}

const groupColumns = `id, display_name, external_id, created_at, updated_at, scim_managed`

// MarkGroupSCIMManaged records that SCIM provisioned a group.
func (s *Store) MarkGroupSCIMManaged(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `UPDATE groups SET scim_managed = true WHERE id = $1`, id); err != nil {
		return fmt.Errorf("mark scim group: %w", err)
	}
	return nil
}

func (s *Store) CreateGroup(ctx context.Context, id, externalID, displayName string) (*Group, error) {
	const q = `INSERT INTO groups (id, display_name, external_id, updated_at) VALUES ($1, $2, NULLIF($3, ''), now()) RETURNING ` + groupColumns
	row := s.pool.QueryRow(ctx, q, id, displayName, externalID)
	g, err := scanGroup(row)
	if err != nil {
		return nil, fmt.Errorf("create group: %w", nameTaken(err))
	}
	g.MemberIDs = []string{}
	return g, nil
}

func (s *Store) GetGroup(ctx context.Context, id string) (*Group, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+groupColumns+` FROM groups WHERE id = $1`, id)
	g, err := scanGroup(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get group: %w", err)
	}
	members, err := s.ListGroupMemberIDs(ctx, id)
	if err != nil {
		return nil, err
	}
	g.MemberIDs = members
	return g, nil
}

func (s *Store) FindGroupByExternalID(ctx context.Context, externalID string) (*Group, error) {
	row := s.pool.QueryRow(ctx, `SELECT `+groupColumns+` FROM groups WHERE external_id = $1`, externalID)
	g, err := scanGroup(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("find group by external id: %w", err)
	}
	return g, nil
}

// ListGroups returns a page of groups, optionally filtered to an exact
// displayName match, and how many there are.
func (s *Store) ListGroups(ctx context.Context, displayNameEquals string, startIndex, count int) ([]Group, int, error) {
	return s.listGroups(ctx, `($1 = '' OR display_name = $1)`, []any{displayNameEquals}, startIndex, count)
}

// ListSCIMGroups is ListGroups for the groups SCIM manages alone. attr is
// "displayName", "externalId" or empty for all of them.
func (s *Store) ListSCIMGroups(ctx context.Context, attr, value string, offset, count int) ([]Group, int, error) {
	return s.listGroups(ctx, `scim_managed AND ($1 <> 'displayName' OR lower(display_name) = lower($2)) AND ($1 <> 'externalId' OR external_id = $2)`,
		[]any{attr, value}, offset, count)
}

func (s *Store) listGroups(ctx context.Context, where string, args []any, offset, count int) ([]Group, int, error) {
	var total int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM groups WHERE `+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count groups: %w", err)
	}
	page := fmt.Sprintf(` ORDER BY display_name, id LIMIT $%d OFFSET $%d`, len(args)+1, len(args)+2)
	rows, err := s.pool.Query(ctx, `SELECT `+groupColumns+` FROM groups WHERE `+where+page, append(args, count, offset)...)
	if err != nil {
		return nil, 0, fmt.Errorf("list groups: %w", err)
	}
	defer rows.Close()

	var out []Group
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("scan group row: %w", err)
		}
		out = append(out, *g)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("list groups: %w", err)
	}
	// After the list has given its connection back: holding one while asking
	// for another, as many lists as there are connections wait for each other.
	rows.Close()
	for i := range out {
		if out[i].MemberIDs, err = s.ListGroupMemberIDs(ctx, out[i].ID); err != nil {
			return nil, 0, err
		}
	}
	return out, total, nil
}

func (s *Store) RenameGroup(ctx context.Context, id, displayName string) (*Group, error) {
	const q = `UPDATE groups SET display_name = $2, updated_at = now() WHERE id = $1 RETURNING ` + groupColumns
	row := s.pool.QueryRow(ctx, q, id, displayName)
	g, err := scanGroup(row)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("rename group: %w", nameTaken(err))
	}
	members, err := s.ListGroupMemberIDs(ctx, id)
	if err != nil {
		return nil, err
	}
	g.MemberIDs = members
	return g, nil
}

// SetGroupExternalID changes the ID an identity provider finds a group by;
// empty clears it.
func (s *Store) SetGroupExternalID(ctx context.Context, id, externalID string) error {
	if _, err := s.pool.Exec(ctx, `UPDATE groups SET external_id = NULLIF($2, ''), updated_at = now() WHERE id = $1`, id, externalID); err != nil {
		return fmt.Errorf("set group external id: %w", nameTaken(err))
	}
	return nil
}

func (s *Store) DeleteGroup(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM groups WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete group: %w", err)
	}
	return nil
}

func (s *Store) ListGroupMemberIDs(ctx context.Context, groupID string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT user_id FROM group_members WHERE group_id = $1 ORDER BY user_id`, groupID)
	if err != nil {
		return nil, fmt.Errorf("list group members: %w", err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("scan group member: %w", err)
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

func (s *Store) AddGroupMember(ctx context.Context, groupID, userID string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, groupID, userID)
	if err != nil {
		return fmt.Errorf("add group member: %w", err)
	}
	return nil
}

func (s *Store) RemoveGroupMember(ctx context.Context, groupID, userID string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM group_members WHERE group_id = $1 AND user_id = $2`, groupID, userID)
	if err != nil {
		return fmt.Errorf("remove group member: %w", err)
	}
	return nil
}

// ReplaceGroupMembers overwrites full membership (PUT semantics).
func (s *Store) ReplaceGroupMembers(ctx context.Context, groupID string, userIDs []string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin replace group members: %w", err)
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `DELETE FROM group_members WHERE group_id = $1`, groupID); err != nil {
		return fmt.Errorf("clear group members: %w", err)
	}
	for _, uid := range userIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO group_members (group_id, user_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, groupID, uid); err != nil {
			return fmt.Errorf("insert group member: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit replace group members: %w", err)
	}
	return nil
}
