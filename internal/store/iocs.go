package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Indicators of compromise, and where they have been seen.
//
// The hunt runs over cached sensor data rather than sweeping the fleet: the
// whole point of the sensor model is that the estate's state is already
// here, so "is this hash anywhere" should be a database question answered in
// milliseconds, not thirty-nine machines woken up to grep their own disks.

const (
	IOCFileHash    = "file_hash"
	IOCFilePath    = "file_path"
	IOCProcessName = "process_name"
	IOCIPAddress   = "ip"
	IOCAppName     = "app_name"
)

type IOC struct {
	ID          string    `json:"id"`
	Name        string    `json:"name" api:"required"`
	Kind        string    `json:"kind" api:"required"`
	Value       string    `json:"value" api:"required"`
	Severity    string    `json:"severity"`
	Description string    `json:"description"`
	Source      string    `json:"source"`
	Enabled     bool      `json:"enabled"`
	CreatedAt   time.Time `json:"created_at" api:"readonly"`
	CreatedBy   string    `json:"created_by" api:"readonly"`
}

// IOCFinding is one indicator seen on one endpoint.
type IOCFinding struct {
	ID           string    `json:"id"`
	IOCID        string    `json:"ioc_id"`
	AgentID      string    `json:"agent_id"`
	Hostname     string    `json:"hostname,omitempty"`
	MatchedValue string    `json:"matched_value"`
	Context      string    `json:"context"`
	FirstSeen    time.Time `json:"first_seen"`
	LastSeen     time.Time `json:"last_seen"`
	Acknowledged bool      `json:"acknowledged"`
	// Denormalised from the indicator so the findings list can be read
	// without joining every row back to what it means.
	IOCName     string `json:"ioc_name,omitempty"`
	IOCKind     string `json:"ioc_kind,omitempty"`
	IOCSeverity string `json:"ioc_severity,omitempty"`
	// Happened marks something that took place, such as a process start,
	// rather than a state a hunt found again: see recordIOCFinding.
	Happened bool `json:"-"`
	// Watched says that hunts have looked for longer than IOCGone, so that
	// an old LastSeen means it was gone and not that nobody looked.
	Watched bool `json:"-"`
}

// IOCGone is how long a hunt must not have found something for finding it
// again to be news. A day, because an endpoint that is off for a night, or a
// connection that comes and goes, is not.
const IOCGone = 24 * time.Hour

const iocColumns = `id, name, kind, value, severity, description, source, enabled, created_at, created_by`

func scanIOC(row pgx.Row) (*IOC, error) {
	var i IOC
	if err := row.Scan(&i.ID, &i.Name, &i.Kind, &i.Value, &i.Severity,
		&i.Description, &i.Source, &i.Enabled, &i.CreatedAt, &i.CreatedBy); err != nil {
		return nil, err
	}
	return &i, nil
}

func (s *Store) ListIOCs(ctx context.Context) ([]IOC, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+iocColumns+` FROM iocs ORDER BY lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list indicators: %w", err)
	}
	defer rows.Close()
	var out []IOC
	for rows.Next() {
		i, err := scanIOC(rows)
		if err != nil {
			return nil, fmt.Errorf("scan indicator: %w", err)
		}
		out = append(out, *i)
	}
	return out, rows.Err()
}

// GetIOC is one indicator, or nil.
func (s *Store) GetIOC(ctx context.Context, id string) (*IOC, error) {
	i, err := scanIOC(s.pool.QueryRow(ctx, `SELECT `+iocColumns+` FROM iocs WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get indicator: %w", err)
	}
	return i, nil
}

// UpsertIOC saves an indicator. One that now looks for something else loses its
// findings, as if it had been deleted and another made: they name what was
// found for the old value, and one that is still open would keep a hunt from
// announcing the same file or process for the new one.
func (s *Store) UpsertIOC(ctx context.Context, i IOC) (*IOC, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("upsert indicator: %w", err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM ioc_findings f USING iocs i WHERE f.ioc_id = i.id AND i.id = $1
		AND (i.kind <> $2 OR lower(btrim(i.value)) <> lower(btrim($3)))`, i.ID, i.Kind, i.Value); err != nil {
		return nil, fmt.Errorf("drop the findings of the old value: %w", err)
	}
	const q = `
INSERT INTO iocs (id, name, kind, value, severity, description, source, enabled, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
ON CONFLICT (id) DO UPDATE SET
  name = EXCLUDED.name, kind = EXCLUDED.kind, value = EXCLUDED.value,
  severity = EXCLUDED.severity, description = EXCLUDED.description,
  source = EXCLUDED.source, enabled = EXCLUDED.enabled
RETURNING ` + iocColumns
	out, err := scanIOC(tx.QueryRow(ctx, q, i.ID, i.Name, i.Kind, i.Value,
		i.Severity, i.Description, i.Source, i.Enabled, i.CreatedBy))
	if err != nil {
		return nil, fmt.Errorf("upsert indicator: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("upsert indicator: %w", err)
	}
	return out, nil
}

func (s *Store) DeleteIOC(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM iocs WHERE id = $1`, id); err != nil {
		return fmt.Errorf("delete indicator: %w", err)
	}
	return nil
}

// RecordIOCFinding upserts a sighting. Returns true when it is worth raising
// a notification: the first time this indicator has been seen on this
// endpoint, or again after somebody acknowledged it, which opens it again. A
// hunt runs on a timer and finds what merely stayed every fifteen minutes, so
// that alone does neither; what a hunt had not found for IOCGone, or an event
// that Happened, does.
func (s *Store) RecordIOCFinding(ctx context.Context, f IOCFinding) (bool, error) {
	return recordIOCFinding(ctx, s.pool, f)
}

func recordIOCFinding(ctx context.Context, db queryer, f IOCFinding) (bool, error) {
	const q = `
INSERT INTO ioc_findings (id, ioc_id, agent_id, matched_value, context)
SELECT $1, id, $3, $4, $5 FROM iocs WHERE id = $2
ON CONFLICT (ioc_id, agent_id, matched_value) DO UPDATE SET
  last_seen = now(), context = EXCLUDED.context,
  acknowledged = ioc_findings.acknowledged AND NOT ($6 OR $7 AND ioc_findings.last_seen < now() - make_interval(secs => $8))
RETURNING (xmax = 0) OR (NOT acknowledged AND coalesce((SELECT was.acknowledged FROM ioc_findings was
  WHERE was.ioc_id = $2 AND was.agent_id = $3 AND was.matched_value = $4), false))`
	makeStorable(&f.MatchedValue, &f.Context)
	f.MatchedValue = indexedText(f.MatchedValue)
	inserted, _, err := newRow(db.QueryRow(ctx, q, f.ID, f.IOCID, f.AgentID, f.MatchedValue, f.Context, f.Happened, f.Watched, IOCGone.Seconds()))
	if err != nil {
		return false, fmt.Errorf("record indicator finding: %w", err)
	}
	return inserted, nil
}

// FindingCounts says how much a capped list of findings leaves out.
type FindingCounts struct {
	Total       int // findings recorded
	Outstanding int // of those, not acknowledged
	Endpoints   int // endpoints with an outstanding one
}

const findingCounts = `SELECT count(*), count(*) FILTER (WHERE NOT acknowledged),
       count(DISTINCT agent_id) FILTER (WHERE NOT acknowledged) FROM `

func (s *Store) CountIOCFindings(ctx context.Context) (FindingCounts, error) {
	return s.countFindings(ctx, findingCounts+`ioc_findings`)
}

func (s *Store) CountSignalFindings(ctx context.Context) (FindingCounts, error) {
	return s.countFindings(ctx, findingCounts+`signal_findings`)
}

// CountRuleFindings counts one rule's findings, or all with no ruleID.
func (s *Store) CountRuleFindings(ctx context.Context, ruleID string) (FindingCounts, error) {
	return s.countFindings(ctx, findingCounts+`rule_findings WHERE ($1 = '' OR rule_id = $1)`, ruleID)
}

func (s *Store) countFindings(ctx context.Context, q string, args ...any) (FindingCounts, error) {
	var n FindingCounts
	if err := s.pool.QueryRow(ctx, q, args...).Scan(&n.Total, &n.Outstanding, &n.Endpoints); err != nil {
		return n, fmt.Errorf("count findings: %w", err)
	}
	return n, nil
}

func (s *Store) ListIOCFindings(ctx context.Context, limit int) ([]IOCFinding, error) {
	if limit <= 0 {
		limit = 500
	}
	const q = `
SELECT f.id, f.ioc_id, f.agent_id, coalesce(a.hostname, ''), f.matched_value, f.context,
       f.first_seen, f.last_seen, f.acknowledged, i.name, i.kind, i.severity
FROM ioc_findings f
JOIN iocs i ON i.id = f.ioc_id
LEFT JOIN agents a ON a.agent_id = f.agent_id
ORDER BY f.acknowledged, f.last_seen DESC
LIMIT $1`
	rows, err := s.pool.Query(ctx, q, limit)
	if err != nil {
		return nil, fmt.Errorf("list indicator findings: %w", err)
	}
	defer rows.Close()
	var out []IOCFinding
	for rows.Next() {
		var f IOCFinding
		if err := rows.Scan(&f.ID, &f.IOCID, &f.AgentID, &f.Hostname, &f.MatchedValue,
			&f.Context, &f.FirstSeen, &f.LastSeen, &f.Acknowledged,
			&f.IOCName, &f.IOCKind, &f.IOCSeverity); err != nil {
			return nil, fmt.Errorf("scan indicator finding: %w", err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// AcknowledgeIOCFinding marks a sighting handled, and answers which one it
// was: nil for one that does not exist. It is not deleted: losing the record
// that something was once there is exactly the wrong outcome for the one table
// where history is the point.
func (s *Store) AcknowledgeIOCFinding(ctx context.Context, id string, ack bool) (*IOCFinding, error) {
	f := IOCFinding{ID: id, Acknowledged: ack}
	err := s.pool.QueryRow(ctx, `UPDATE ioc_findings f SET acknowledged = $2 FROM iocs i WHERE f.id = $1 AND i.id = f.ioc_id
		RETURNING f.ioc_id, f.agent_id, f.matched_value, i.name`, id, ack).Scan(&f.IOCID, &f.AgentID, &f.MatchedValue, &f.IOCName)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("acknowledge indicator finding: %w", err)
	}
	return &f, nil
}
