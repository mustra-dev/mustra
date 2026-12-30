package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// DeviceReplacementProduct is one product found on the old endpoint of a
// device replacement, and what became of it: already on the new endpoint,
// or with no catalog package that installs it there.
type DeviceReplacementProduct struct {
	// Key is the product's normalised identity (the Inventory & Usage key).
	Key        string `json:"product_key"`
	Name       string `json:"name"`
	Vendor     string `json:"vendor,omitempty"`
	OldVersion string `json:"old_version,omitempty"`
	NewVersion string `json:"new_version,omitempty"`
	// PackageID and PackageName name the catalog package that matched the
	// product, when one did but does not install it on the new endpoint.
	PackageID   string `json:"package_id,omitempty"`
	PackageName string `json:"package_name,omitempty"`
	// Reason says why the product is in its list, in words.
	Reason string `json:"reason,omitempty"`
}

// DeviceReplacementItem is one catalog package a device replacement
// installs on the new endpoint, with the deployment that carries it.
type DeviceReplacementItem struct {
	PackageID   string `json:"package_id"`
	PackageName string `json:"package_name"`
	Version     string `json:"version,omitempty"`
	// Products are the names of the old endpoint's products this package
	// matched there.
	Products []string `json:"products"`
	// RunID is the ordinary software deployment that installs it; the
	// item's status is derived from that run's result on the new endpoint.
	RunID string `json:"run_id,omitempty"`
	// ApprovalID is set when the deployment was parked for approval.
	ApprovalID string `json:"approval_id,omitempty"`
	// Status: pending, running, awaiting_approval, installed, failed,
	// timed_out, no_response, skipped or refused. Stored once the job
	// finishes; while it runs it is derived on every read.
	Status string `json:"status,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// DeviceReplacementOptions is what a device replacement does besides
// installing software. Everything is off unless asked for.
type DeviceReplacementOptions struct {
	// CarryGroups adds the new endpoint to the manual (static) computer
	// groups the old one is in. Groups with rules are never changed. Needs
	// groups.manage.
	CarryGroups bool `json:"carry_groups,omitempty"`
	// CarryAttributes copies the old endpoint's owner and location. A value
	// the new endpoint already has is kept. Needs groups.manage.
	CarryAttributes bool `json:"carry_attributes,omitempty"`
	// CarryRequests grants the new endpoint the Self Service requests that
	// are approved, and not revoked, for the old one.
	CarryRequests bool `json:"carry_requests,omitempty"`
	// RetireOld retires the old endpoint once the job has completed. A job
	// that ends any other way leaves it alone.
	RetireOld bool `json:"retire_old,omitempty"`
	// OldLifecycleState is set as the old endpoint's lifecycle_state
	// attribute once the job has completed: one of that attribute's options,
	// such as "spare". Needs groups.manage.
	OldLifecycleState string `json:"old_lifecycle_state,omitempty"`
}

// DeviceReplacementOptionResult is what became of one thing a device
// replacement did besides installing software.
type DeviceReplacementOptionResult struct {
	// Kind is group, attribute, request, lifecycle_state or retire.
	Kind string `json:"kind"`
	// Name is the group, attribute or package, or the state set.
	Name string `json:"name,omitempty"`
	// Status is pending, done, kept (the new endpoint had it already),
	// nothing (the old endpoint had none), skipped (the job did not
	// complete), refused (outside the requester's rights), waiting (the old
	// endpoint was still online and is retired once it has been offline for
	// 24 hours) or failed.
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// DeviceReplacement is one device replacement job: the software of an old
// endpoint, installed on the endpoint that replaces it.
type DeviceReplacement struct {
	ID          string `json:"id"`
	OldAgentID  string `json:"old_agent_id"`
	OldHostname string `json:"old_hostname"`
	OldOS       string `json:"old_os"`
	NewAgentID  string `json:"new_agent_id"`
	NewHostname string `json:"new_hostname"`
	NewOS       string `json:"new_os"`
	// Ticket is the external ticket the job answers (a ServiceNow incident
	// or request number, or a sys_id), if one was given.
	Ticket       string `json:"ticket,omitempty"`
	AllowCrossOS bool   `json:"allow_cross_os"`
	RequestedBy  string `json:"requested_by"`
	// Source is "console" or "api" (an API token started it).
	Source         string                     `json:"source"`
	Items          []DeviceReplacementItem    `json:"items"`
	AlreadyPresent []DeviceReplacementProduct `json:"already_present"`
	NoMatch        []DeviceReplacementProduct `json:"no_match"`
	// Options is what the job was asked to do besides installing software,
	// and OptionResults what became of it.
	Options       DeviceReplacementOptions        `json:"options"`
	OptionResults []DeviceReplacementOptionResult `json:"option_results"`
	// RequestedToken is the API token that started the job, "" for a person.
	RequestedToken string     `json:"-"`
	CreatedAt      time.Time  `json:"created_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
	// NoteStatus is what became of the report to the ticket: "" (no
	// ticket), "pending", "posted", "failed", "not_configured" or "skipped"
	// (a ticket reference that is not a ServiceNow one).
	NoteStatus string     `json:"note_status,omitempty"`
	NoteDetail string     `json:"note_detail,omitempty"`
	NotedAt    *time.Time `json:"noted_at,omitempty"`
}

const deviceReplacementColumns = `id, old_agent_id, old_hostname, old_os, new_agent_id, new_hostname, new_os,
       ticket, allow_cross_os, requested_by, source, items, already_present, no_match,
       created_at, finished_at, note_status, note_detail, noted_at, options, option_results, requested_token`

func scanDeviceReplacement(row pgx.Row) (*DeviceReplacement, error) {
	var d DeviceReplacement
	var items, present, noMatch, options, results []byte
	if err := row.Scan(&d.ID, &d.OldAgentID, &d.OldHostname, &d.OldOS, &d.NewAgentID, &d.NewHostname, &d.NewOS,
		&d.Ticket, &d.AllowCrossOS, &d.RequestedBy, &d.Source, &items, &present, &noMatch,
		&d.CreatedAt, &d.FinishedAt, &d.NoteStatus, &d.NoteDetail, &d.NotedAt,
		&options, &results, &d.RequestedToken); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(items, &d.Items); err != nil {
		return nil, fmt.Errorf("device replacement %s items: %w", d.ID, err)
	}
	if err := json.Unmarshal(present, &d.AlreadyPresent); err != nil {
		return nil, fmt.Errorf("device replacement %s already present: %w", d.ID, err)
	}
	if err := json.Unmarshal(noMatch, &d.NoMatch); err != nil {
		return nil, fmt.Errorf("device replacement %s no match: %w", d.ID, err)
	}
	if err := json.Unmarshal(options, &d.Options); err != nil {
		return nil, fmt.Errorf("device replacement %s options: %w", d.ID, err)
	}
	if err := json.Unmarshal(results, &d.OptionResults); err != nil {
		return nil, fmt.Errorf("device replacement %s option results: %w", d.ID, err)
	}
	if d.OptionResults == nil {
		d.OptionResults = []DeviceReplacementOptionResult{}
	}
	if d.Items == nil {
		d.Items = []DeviceReplacementItem{}
	}
	if d.AlreadyPresent == nil {
		d.AlreadyPresent = []DeviceReplacementProduct{}
	}
	if d.NoMatch == nil {
		d.NoMatch = []DeviceReplacementProduct{}
	}
	return &d, nil
}

func marshalList[T any](v []T) ([]byte, error) {
	if v == nil {
		v = []T{}
	}
	return json.Marshal(v)
}

// CreateDeviceReplacement records a new job.
func (s *Store) CreateDeviceReplacement(ctx context.Context, d DeviceReplacement) error {
	items, err := marshalList(d.Items)
	if err != nil {
		return err
	}
	present, err := marshalList(d.AlreadyPresent)
	if err != nil {
		return err
	}
	noMatch, err := marshalList(d.NoMatch)
	if err != nil {
		return err
	}
	options, err := json.Marshal(d.Options)
	if err != nil {
		return err
	}
	results, err := marshalList(d.OptionResults)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `
INSERT INTO device_replacements (id, old_agent_id, old_hostname, old_os, new_agent_id, new_hostname, new_os,
  ticket, allow_cross_os, requested_by, source, items, already_present, no_match, note_status,
  options, option_results, requested_token)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		d.ID, d.OldAgentID, d.OldHostname, d.OldOS, d.NewAgentID, d.NewHostname, d.NewOS,
		d.Ticket, d.AllowCrossOS, d.RequestedBy, d.Source, items, present, noMatch, d.NoteStatus,
		options, results, d.RequestedToken)
	if err != nil {
		return fmt.Errorf("create device replacement: %w", err)
	}
	return nil
}

// SetDeviceReplacementItems stores a running job's items, as dispatched.
func (s *Store) SetDeviceReplacementItems(ctx context.Context, id string, items []DeviceReplacementItem) error {
	raw, err := marshalList(items)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE device_replacements SET items = $2 WHERE id = $1 AND finished_at IS NULL`, id, raw)
	return err
}

// SetDeviceReplacementOptionResults stores what a running job carried over.
func (s *Store) SetDeviceReplacementOptionResults(ctx context.Context, id string, results []DeviceReplacementOptionResult) error {
	raw, err := marshalList(results)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE device_replacements SET option_results = $2 WHERE id = $1 AND finished_at IS NULL`, id, raw)
	return err
}

// SetFinishedReplacementOptionResults stores what became of an old endpoint
// that was still online when its job finished.
func (s *Store) SetFinishedReplacementOptionResults(ctx context.Context, id string, results []DeviceReplacementOptionResult) error {
	raw, err := marshalList(results)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `UPDATE device_replacements SET option_results = $2 WHERE id = $1 AND finished_at IS NOT NULL`, id, raw)
	return err
}

// GetDeviceReplacement returns one job, or nil.
func (s *Store) GetDeviceReplacement(ctx context.Context, id string) (*DeviceReplacement, error) {
	d, err := scanDeviceReplacement(s.pool.QueryRow(ctx, `SELECT `+deviceReplacementColumns+` FROM device_replacements WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return d, err
}

// ListDeviceReplacements returns the newest jobs first; unfinished only
// lists the jobs still running.
func (s *Store) ListDeviceReplacements(ctx context.Context, limit int, unfinished bool) ([]DeviceReplacement, error) {
	if limit <= 0 {
		limit = 200
	}
	return s.queryDeviceReplacements(ctx, `WHERE ($2 = false OR finished_at IS NULL) ORDER BY created_at DESC LIMIT $1`, limit, unfinished)
}

// DeviceReplacementsAwaitingRetire lists the finished jobs whose old
// endpoint was still online and is to be retired once it is not.
func (s *Store) DeviceReplacementsAwaitingRetire(ctx context.Context) ([]DeviceReplacement, error) {
	return s.queryDeviceReplacements(ctx, `WHERE finished_at IS NOT NULL AND option_results @> '[{"kind": "retire", "status": "waiting"}]' ORDER BY created_at`)
}

// DeviceReplacementsAwaitingNote lists the jobs that finished before then and
// whose report never reached an outcome: the server stopped while posting it.
func (s *Store) DeviceReplacementsAwaitingNote(ctx context.Context, before time.Time) ([]DeviceReplacement, error) {
	return s.queryDeviceReplacements(ctx, `WHERE finished_at < $1 AND ticket <> '' AND note_status = 'pending' ORDER BY finished_at LIMIT 50`, before)
}

func (s *Store) queryDeviceReplacements(ctx context.Context, where string, args ...any) ([]DeviceReplacement, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+deviceReplacementColumns+` FROM device_replacements `+where, args...)
	if err != nil {
		return nil, fmt.Errorf("list device replacements: %w", err)
	}
	defer rows.Close()
	out := []DeviceReplacement{}
	for rows.Next() {
		d, err := scanDeviceReplacement(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *d)
	}
	return out, rows.Err()
}

// FinishDeviceReplacement stores a job's final results and marks it
// finished. It reports false when the job had already been finished, so
// of two servers sweeping the same job only one reports it to its ticket.
func (s *Store) FinishDeviceReplacement(ctx context.Context, id string, items []DeviceReplacementItem, results []DeviceReplacementOptionResult, noteStatus string) (bool, error) {
	raw, err := marshalList(items)
	if err != nil {
		return false, err
	}
	rawResults, err := marshalList(results)
	if err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE device_replacements SET items = $2, finished_at = now(), note_status = $3, option_results = $4
WHERE id = $1 AND finished_at IS NULL`, id, raw, noteStatus, rawResults)
	if err != nil {
		return false, fmt.Errorf("finish device replacement: %w", err)
	}
	return tag.RowsAffected() == 1, nil
}

// SetDeviceReplacementNote records what became of the report to the
// job's ticket.
func (s *Store) SetDeviceReplacementNote(ctx context.Context, id, status, detail string) error {
	_, err := s.pool.Exec(ctx, `UPDATE device_replacements SET note_status = $2, note_detail = $3, noted_at = now() WHERE id = $1`, id, status, detail)
	return err
}
