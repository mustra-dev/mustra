package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// MDMUpdatePolicy keeps the supervised Macs of computer groups on the newest
// macOS version Apple offers them.
type MDMUpdatePolicy struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// GroupIDs are the computer groups. A policy without one reaches nobody.
	GroupIDs []string `json:"group_ids"`
	// GroupDeleted means one of the groups was deleted. The policy is paused
	// until somebody saves it again with the groups it should have.
	GroupDeleted bool `json:"group_deleted"`
	// MajorUpgrades also takes a Mac to a newer major version. Without it a
	// Mac stays on the major version it runs.
	MajorUpgrades bool `json:"major_upgrades"`
	// Days is how long the person has: the deadline is the first TimeOfDay
	// at least this many days after Apple released the version, or after it
	// was first on offer to that Mac here, whichever is later.
	Days int `json:"days"`
	// TimeOfDay is on the Mac's own clock, such as 18:00.
	TimeOfDay string `json:"time_of_day"`
	// Weekdays are the days a deadline may fall on, 0 being Sunday; empty
	// means any day.
	Weekdays []int `json:"weekdays"`
	// DetailsURL is an https page the person can open to read why.
	DetailsURL string `json:"details_url,omitempty"`
	Enabled    bool   `json:"enabled"`
	// ApprovalID is the approval it was saved under, if one was needed.
	ApprovalID string    `json:"approval_id,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	CreatedBy  string    `json:"created_by"`
	UpdatedAt  time.Time `json:"updated_at"`
	// UpdatedBy saved it last. It acts with the rights this person has at
	// each run.
	UpdatedBy string `json:"updated_by"`
	// LastResult says what the last run did, and LastError why the policy
	// could not act at all.
	LastRunAt  *time.Time `json:"last_run_at,omitempty"`
	LastResult string     `json:"last_result,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
}

// Terms is everything a deadline is worked out from. One set under other
// terms than the policy has now is worked out again; a new name or a new
// group changes no deadline.
func (p MDMUpdatePolicy) Terms() string {
	return fmt.Sprintf("major=%t days=%d at=%s on=%v url=%s", p.MajorUpgrades, p.Days, p.TimeOfDay, p.Weekdays, p.DetailsURL)
}

const mdmUpdatePolicyColumns = `id, name, group_ids, group_deleted, major_upgrades, days, time_of_day, weekdays, details_url, enabled,
	approval_id, created_at, created_by, updated_at, updated_by, last_run_at, last_result, last_error`

func scanMDMUpdatePolicy(row pgx.CollectableRow) (p MDMUpdatePolicy, err error) {
	err = row.Scan(&p.ID, &p.Name, &p.GroupIDs, &p.GroupDeleted, &p.MajorUpgrades, &p.Days, &p.TimeOfDay, &p.Weekdays, &p.DetailsURL, &p.Enabled,
		&p.ApprovalID, &p.CreatedAt, &p.CreatedBy, &p.UpdatedAt, &p.UpdatedBy, &p.LastRunAt, &p.LastResult, &p.LastError)
	return p, err
}

// ListMDMUpdatePolicies lists the policies, the oldest first: that is the
// order in which they decide for a Mac several of them cover.
func (s *Store) ListMDMUpdatePolicies(ctx context.Context) ([]MDMUpdatePolicy, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+mdmUpdatePolicyColumns+` FROM mdm_update_policies ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("list mdm update policies: %w", err)
	}
	return pgx.CollectRows(rows, scanMDMUpdatePolicy)
}

// GetMDMUpdatePolicy returns one policy, or nil.
func (s *Store) GetMDMUpdatePolicy(ctx context.Context, id string) (*MDMUpdatePolicy, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+mdmUpdatePolicyColumns+` FROM mdm_update_policies WHERE id = $1`, id)
	if err != nil {
		return nil, fmt.Errorf("get mdm update policy: %w", err)
	}
	p, err := pgx.CollectExactlyOneRow(rows, scanMDMUpdatePolicy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get mdm update policy: %w", err)
	}
	return &p, nil
}

// MDMUpdatePoliciesOfGroup names the policies made for a computer group.
func (s *Store) MDMUpdatePoliciesOfGroup(ctx context.Context, groupID string) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT name FROM mdm_update_policies WHERE $1 = ANY(group_ids) ORDER BY created_at, id`, groupID)
	if err != nil {
		return nil, fmt.Errorf("mdm update policies of group: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// ErrMDMPolicyGroupGone says a group was deleted while a policy for it was
// being saved.
var ErrMDMPolicyGroupGone = errors.New("one of the computer groups no longer exists; choose again")

// SaveMDMUpdatePolicy creates a policy, or changes the one with this ID;
// CreatedAt and CreatedBy are kept then. It returns nil when update is set
// and there is no such policy any more.
func (s *Store) SaveMDMUpdatePolicy(ctx context.Context, p MDMUpdatePolicy, update bool) (*MDMUpdatePolicy, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	// Locked against DeleteComputerGroupAndOrphans, which would otherwise
	// miss a policy saved while it runs.
	rows, err := tx.Query(ctx, `SELECT id FROM computer_groups WHERE id = ANY($1) FOR SHARE`, p.GroupIDs)
	if err != nil {
		return nil, fmt.Errorf("save mdm update policy: %w", err)
	}
	found, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("save mdm update policy: %w", err)
	}
	if len(p.GroupIDs) == 0 || len(found) != len(p.GroupIDs) {
		return nil, ErrMDMPolicyGroupGone
	}
	if p.Weekdays == nil {
		p.Weekdays = []int{}
	}
	q := `INSERT INTO mdm_update_policies (id, name, group_ids, major_upgrades, days, time_of_day, weekdays, details_url, enabled, approval_id, updated_by, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$11) RETURNING ` + mdmUpdatePolicyColumns
	if update {
		q = `UPDATE mdm_update_policies SET name = $2, group_ids = $3, group_deleted = false, major_upgrades = $4, days = $5, time_of_day = $6,
	weekdays = $7, details_url = $8, enabled = $9, approval_id = $10, updated_by = $11, updated_at = now(), last_error = ''
WHERE id = $1 RETURNING ` + mdmUpdatePolicyColumns
	}
	rows, err = tx.Query(ctx, q, p.ID, p.Name, p.GroupIDs, p.MajorUpgrades, p.Days, p.TimeOfDay, p.Weekdays, p.DetailsURL, p.Enabled, p.ApprovalID, p.UpdatedBy)
	if err != nil {
		return nil, fmt.Errorf("save mdm update policy: %w", err)
	}
	out, err := pgx.CollectExactlyOneRow(rows, scanMDMUpdatePolicy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("save mdm update policy: %w", err)
	}
	return &out, tx.Commit(ctx)
}

// DeleteMDMUpdatePolicy reports whether there was one to delete.
func (s *Store) DeleteMDMUpdatePolicy(ctx context.Context, id string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM mdm_update_policies WHERE id = $1`, id)
	if err != nil {
		return false, fmt.Errorf("delete mdm update policy: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// NoteMDMUpdatePolicyRun records what a run did, unless the policy was saved
// again since the run read it. It reports whether stopped is news.
func (s *Store) NoteMDMUpdatePolicyRun(ctx context.Context, p MDMUpdatePolicy, result, stopped string) (news bool, err error) {
	tag, err := s.pool.Exec(ctx, `UPDATE mdm_update_policies SET last_run_at = now(), last_result = $3, last_error = $4 WHERE id = $1 AND updated_at = $2`,
		p.ID, p.UpdatedAt, result, stopped)
	if err != nil {
		return false, fmt.Errorf("note mdm update policy run: %w", err)
	}
	return tag.RowsAffected() == 1 && stopped != "" && stopped != p.LastError, nil
}

// MDMPolicyMac is an enrolled Mac as an update policy looks at it. Of the
// device only what is read here is filled in.
type MDMPolicyMac struct {
	MDMDevice
	// Current is what the Mac is told to install now, or nil.
	Current *MDMOSUpdate
	// Seen holds since when each version is on offer to it.
	Seen map[string]time.Time
	// Withdrawn are the versions whose deadline a policy set and a person
	// took back.
	Withdrawn []string
}

// ListMDMPolicyMacs reads every enrolled Mac in one go: a run looks at all of
// them every few minutes, and most need nothing.
func (s *Store) ListMDMPolicyMacs(ctx context.Context) ([]MDMPolicyMac, error) {
	rows, err := s.pool.Query(ctx, `SELECT d.udid, d.agent_id, d.device_name, d.serial_number, d.os_version, d.build_version, d.enrolled, d.enrolled_at,
	d.device_info, d.ddm_status,
	u.id, u.target_version, u.target_build, u.deadline, u.details_url, u.requested_by, u.created_at, u.policy_id, u.policy_terms,
	(SELECT jsonb_object_agg(v.version, v.seen_at) FROM mdm_versions_seen v WHERE v.udid = d.udid),
	ARRAY(SELECT DISTINCT w.target_version FROM mdm_os_updates w WHERE w.udid = d.udid AND w.policy_id <> ''
		AND w.outcome = 'withdrawn' AND w.ended_by <> '' AND NOT w.ended_by_policy)
FROM mdm_devices d LEFT JOIN mdm_os_updates u ON u.udid = d.udid AND u.ended_at IS NULL
WHERE d.enrolled ORDER BY lower(d.device_name), d.udid`)
	if err != nil {
		return nil, fmt.Errorf("list mdm policy macs: %w", err)
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (m MDMPolicyMac, err error) {
		var id, version, build, deadline, url, by, policy, terms *string
		var at *time.Time
		var seen json.RawMessage
		if err := row.Scan(&m.UDID, &m.AgentID, &m.DeviceName, &m.SerialNumber, &m.OSVersion, &m.BuildVersion, &m.Enrolled, &m.EnrolledAt,
			&m.DeviceInfo, &m.DDMStatus, &id, &version, &build, &deadline, &url, &by, &at, &policy, &terms, &seen, &m.Withdrawn); err != nil {
			return m, err
		}
		if id != nil {
			m.Current = &MDMOSUpdate{ID: *id, UDID: m.UDID, TargetVersion: *version, TargetBuild: *build, Deadline: *deadline, DetailsURL: *url,
				RequestedBy: *by, CreatedAt: *at, PolicyID: *policy, PolicyTerms: *terms}
		}
		if len(seen) > 0 {
			err = json.Unmarshal(seen, &m.Seen)
		}
		return m, err
	})
}

// NoteMDMVersionsSeen records that versions are on offer to Macs as of at;
// versions[i] to udids[i]. What was recorded before stays.
func (s *Store) NoteMDMVersionsSeen(ctx context.Context, udids, versions []string, at time.Time) error {
	if len(udids) == 0 {
		return nil
	}
	// A Mac forgotten meanwhile is left out by the join.
	_, err := s.pool.Exec(ctx, `INSERT INTO mdm_versions_seen (udid, version, seen_at)
SELECT n.udid, n.version, $3 FROM unnest($1::text[], $2::text[]) AS n(udid, version) JOIN mdm_devices d ON d.udid = n.udid
ON CONFLICT DO NOTHING`, udids, versions, at)
	if err != nil {
		return fmt.Errorf("note mdm versions seen: %w", err)
	}
	return nil
}
