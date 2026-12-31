package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Detection rules: YARA and Sigma, one row per rule (schema.sql).

const (
	RuleKindYARA  = "yara"
	RuleKindSigma = "sigma"
)

// DetectionRule is one imported YARA or Sigma rule.
type DetectionRule struct {
	ID   string `json:"id" api:"readonly"`
	Kind string `json:"kind" api:"readonly"`
	// Name is the YARA rule name or the Sigma title, taken from the source.
	Name string `json:"name" api:"readonly"`
	// Source is the rule's text: a YARA rule or a Sigma document, preceded
	// by the rules it depends on, if it uses any.
	Source      string   `json:"source"`
	Severity    string   `json:"severity"`
	Tags        []string `json:"tags"`
	Description string   `json:"description"`
	// Logsource is the Sigma category the rule reads; empty for YARA.
	Logsource string `json:"logsource" api:"readonly"`
	Enabled   bool   `json:"enabled"`
	// ScanOnChange, for a YARA rule, scans each file integrity monitoring
	// reports created or written, on the endpoint that reported it.
	ScanOnChange bool       `json:"scan_on_change"`
	HitCount     int64      `json:"hit_count" api:"readonly"`
	LastHitAt    *time.Time `json:"last_hit_at,omitempty" api:"readonly"`
	CreatedBy    string     `json:"created_by" api:"readonly"`
	CreatedAt    time.Time  `json:"created_at" api:"readonly"`
	UpdatedAt    time.Time  `json:"updated_at" api:"readonly"`
}

const detectionRuleColumns = `id, kind, name, source, severity, tags, description, logsource, enabled, scan_on_change,
	hit_count, last_hit_at, created_by, created_at, updated_at`

func scanDetectionRule(row pgx.Row) (*DetectionRule, error) {
	var r DetectionRule
	if err := row.Scan(&r.ID, &r.Kind, &r.Name, &r.Source, &r.Severity, &r.Tags, &r.Description, &r.Logsource,
		&r.Enabled, &r.ScanOnChange, &r.HitCount, &r.LastHitAt, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt); err != nil {
		return nil, err
	}
	if r.Tags == nil {
		r.Tags = []string{}
	}
	return &r, nil
}

// ListDetectionRules returns every rule, or those of one kind.
func (s *Store) ListDetectionRules(ctx context.Context, kind string) ([]DetectionRule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+detectionRuleColumns+` FROM detection_rules
WHERE ($1 = '' OR kind = $1) ORDER BY kind, lower(name)`, kind)
	if err != nil {
		return nil, fmt.Errorf("list detection rules: %w", err)
	}
	defer rows.Close()
	out := []DetectionRule{}
	for rows.Next() {
		r, err := scanDetectionRule(rows)
		if err != nil {
			return nil, fmt.Errorf("scan detection rule: %w", err)
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

// GetDetectionRule returns nil when there is no such rule.
func (s *Store) GetDetectionRule(ctx context.Context, id string) (*DetectionRule, error) {
	r, err := scanDetectionRule(s.pool.QueryRow(ctx, `SELECT `+detectionRuleColumns+` FROM detection_rules WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get detection rule: %w", err)
	}
	return r, nil
}

// SaveDetectionRule inserts a rule, or replaces the one with the same
// kind and name (re-importing a rule updates it rather than duplicating
// it). created reports which. Counts and history are kept on replace.
func (s *Store) SaveDetectionRule(ctx context.Context, r DetectionRule) (out *DetectionRule, created bool, err error) {
	if r.Tags == nil {
		r.Tags = []string{}
	}
	row := s.pool.QueryRow(ctx, `
INSERT INTO detection_rules (id, kind, name, source, severity, tags, description, logsource, enabled, scan_on_change, created_by)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
ON CONFLICT (kind, name) DO UPDATE SET
  source = EXCLUDED.source, severity = EXCLUDED.severity, tags = EXCLUDED.tags, description = EXCLUDED.description,
  logsource = EXCLUDED.logsource, enabled = EXCLUDED.enabled, scan_on_change = EXCLUDED.scan_on_change, updated_at = now()
RETURNING (xmax = 0), `+detectionRuleColumns,
		r.ID, r.Kind, r.Name, r.Source, r.Severity, r.Tags, r.Description, r.Logsource, r.Enabled, r.ScanOnChange, r.CreatedBy)
	var d DetectionRule
	if err := row.Scan(&created, &d.ID, &d.Kind, &d.Name, &d.Source, &d.Severity, &d.Tags, &d.Description, &d.Logsource,
		&d.Enabled, &d.ScanOnChange, &d.HitCount, &d.LastHitAt, &d.CreatedBy, &d.CreatedAt, &d.UpdatedAt); err != nil {
		return nil, false, fmt.Errorf("save detection rule: %w", err)
	}
	return &d, created, nil
}

// UpdateDetectionRule replaces an existing rule by ID. A rename that
// collides with another rule of the same kind is an error.
func (s *Store) UpdateDetectionRule(ctx context.Context, r DetectionRule) (*DetectionRule, error) {
	if r.Tags == nil {
		r.Tags = []string{}
	}
	out, err := scanDetectionRule(s.pool.QueryRow(ctx, `
UPDATE detection_rules SET name = $2, source = $3, severity = $4, tags = $5, description = $6, logsource = $7,
  enabled = $8, scan_on_change = $9, updated_at = now()
WHERE id = $1 RETURNING `+detectionRuleColumns,
		r.ID, r.Name, r.Source, r.Severity, r.Tags, r.Description, r.Logsource, r.Enabled, r.ScanOnChange))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("update detection rule: %w", err)
	}
	return out, nil
}

// DeleteDetectionRule also takes the rule out of the YARA schedules, but for
// one that names no other: without any it would run every rule.
func (s *Store) DeleteDetectionRule(ctx context.Context, id string) error {
	if err := s.deleteReferenced(ctx, id, `DELETE FROM detection_rules WHERE id = $1`,
		`UPDATE yara_schedules SET rule_ids = array_remove(rule_ids, $1) WHERE $1 = ANY(rule_ids) AND cardinality(array_remove(rule_ids, $1)) > 0`); err != nil {
		return fmt.Errorf("delete detection rule: %w", err)
	}
	return nil
}

// SaveSigmaCount stores what a rule has counted so far. A rule deleted in the
// meantime is not an error.
func (s *Store) SaveSigmaCount(ctx context.Context, ruleID string, state []byte) error {
	if _, err := s.pool.Exec(ctx, `
INSERT INTO sigma_counts (rule_id, state) SELECT id, $2 FROM detection_rules WHERE id = $1
ON CONFLICT (rule_id) DO UPDATE SET state = EXCLUDED.state, saved_at = now()`, ruleID, state); err != nil {
		return fmt.Errorf("save sigma count: %w", err)
	}
	return nil
}

// SigmaCounts returns what SaveSigmaCount stored, by rule.
func (s *Store) SigmaCounts(ctx context.Context) (map[string][]byte, error) {
	rows, err := s.pool.Query(ctx, `SELECT rule_id, state FROM sigma_counts`)
	if err != nil {
		return nil, fmt.Errorf("read sigma counts: %w", err)
	}
	defer rows.Close()
	out := map[string][]byte{}
	for rows.Next() {
		var id string
		var state []byte
		if err := rows.Scan(&id, &state); err != nil {
			return nil, fmt.Errorf("read sigma counts: %w", err)
		}
		out[id] = state
	}
	return out, rows.Err()
}

// RuleFinding is one rule seen on one endpoint.
type RuleFinding struct {
	ID       string `json:"id"`
	RuleID   string `json:"rule_id"`
	AgentID  string `json:"agent_id"`
	Hostname string `json:"hostname,omitempty"`
	// MatchedValue is the file path for a YARA finding; empty for Sigma,
	// whose findings are one per rule per endpoint.
	MatchedValue string `json:"matched_value"`
	Context      string `json:"context"`
	// Detail is the evidence: for YARA the file's SHA-256, size and
	// matched strings; for Sigma the last matching event's fields.
	Detail       map[string]any `json:"detail"`
	Count        int64          `json:"count"`
	FirstSeen    time.Time      `json:"first_seen"`
	LastSeen     time.Time      `json:"last_seen"`
	Acknowledged bool           `json:"acknowledged"`
	RuleName     string         `json:"rule_name,omitempty"`
	RuleKind     string         `json:"rule_kind,omitempty"`
	RuleSeverity string         `json:"rule_severity,omitempty"`
}

// RecordRuleFinding upserts a finding and adds count to the rule's hits.
// It returns true when the finding is new or was acknowledged, which are the
// moments worth a notification. A repeat re-opens an acknowledged finding, as
// a signal's does: acknowledging hides it until it fires there again.
//
// A finding of a scan that already counted here is left as it is: the
// report of a scan can be delivered more than once.
func (s *Store) RecordRuleFinding(ctx context.Context, f RuleFinding) (bool, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("record rule finding: %w", err)
	}
	defer tx.Rollback(ctx)
	isNew, err := recordRuleFinding(ctx, tx, f)
	if err != nil {
		return false, err
	}
	return isNew, tx.Commit(ctx)
}

func recordRuleFinding(ctx context.Context, tx pgx.Tx, f RuleFinding) (bool, error) {
	makeStorable(&f.MatchedValue, &f.Context)
	f.MatchedValue = indexedText(f.MatchedValue)
	detail, err := json.Marshal(f.Detail)
	if err != nil || f.Detail == nil {
		detail = []byte("{}")
	}
	count := max(f.Count, 1)
	if scan, _ := f.Detail["scan_id"].(string); scan != "" {
		var counted bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM rule_findings
WHERE rule_id = $1 AND agent_id = $2 AND matched_value = $3 AND detail->>'scan_id' = $4)`,
			f.RuleID, f.AgentID, f.MatchedValue, scan).Scan(&counted); err != nil {
			return false, fmt.Errorf("record rule finding: %w", err)
		}
		if counted {
			return false, nil
		}
	}
	inserted, gone, err := newRow(tx.QueryRow(ctx, `
INSERT INTO rule_findings (id, rule_id, agent_id, matched_value, context, detail, count)
SELECT $1, id, $3, $4, $5, $6, $7 FROM detection_rules WHERE id = $2
ON CONFLICT (rule_id, agent_id, matched_value) DO UPDATE SET
  last_seen = now(), context = EXCLUDED.context, detail = EXCLUDED.detail,
  count = rule_findings.count + EXCLUDED.count, acknowledged = false
RETURNING (xmax = 0) OR coalesce((SELECT was.acknowledged FROM rule_findings was
  WHERE was.rule_id = $2 AND was.agent_id = $3 AND was.matched_value = $4), false)`, f.ID, f.RuleID, f.AgentID, f.MatchedValue, f.Context, detail, count))
	if err != nil {
		return false, fmt.Errorf("record rule finding: %w", err)
	}
	if gone {
		return false, nil
	}
	if _, err := tx.Exec(ctx, `UPDATE detection_rules SET hit_count = hit_count + $2, last_hit_at = now() WHERE id = $1`,
		f.RuleID, count); err != nil {
		return false, fmt.Errorf("count rule hit: %w", err)
	}
	return inserted, nil
}

// ListRuleFindings returns findings newest first, open ones before
// acknowledged ones; ruleID narrows to one rule.
func (s *Store) ListRuleFindings(ctx context.Context, ruleID string, limit int) ([]RuleFinding, error) {
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	rows, err := s.pool.Query(ctx, `
SELECT f.id, f.rule_id, f.agent_id, coalesce(a.hostname, ''), f.matched_value, f.context, f.detail, f.count,
       f.first_seen, f.last_seen, f.acknowledged, r.name, r.kind, r.severity
FROM rule_findings f
JOIN detection_rules r ON r.id = f.rule_id
LEFT JOIN agents a ON a.agent_id = f.agent_id
WHERE ($1 = '' OR f.rule_id = $1)
ORDER BY f.acknowledged, f.last_seen DESC
LIMIT $2`, ruleID, limit)
	if err != nil {
		return nil, fmt.Errorf("list rule findings: %w", err)
	}
	defer rows.Close()
	out := []RuleFinding{}
	for rows.Next() {
		var f RuleFinding
		var detail []byte
		if err := rows.Scan(&f.ID, &f.RuleID, &f.AgentID, &f.Hostname, &f.MatchedValue, &f.Context, &detail, &f.Count,
			&f.FirstSeen, &f.LastSeen, &f.Acknowledged, &f.RuleName, &f.RuleKind, &f.RuleSeverity); err != nil {
			return nil, fmt.Errorf("scan rule finding: %w", err)
		}
		_ = json.Unmarshal(detail, &f.Detail)
		if f.Detail == nil {
			f.Detail = map[string]any{}
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// AcknowledgeRuleFinding marks a finding handled, or re-opens it. It
// reports false when there is no such finding.
func (s *Store) AcknowledgeRuleFinding(ctx context.Context, id string, ack bool) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE rule_findings SET acknowledged = $2 WHERE id = $1`, id, ack)
	if err != nil {
		return false, fmt.Errorf("acknowledge rule finding: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

// YaraScan is one scan on one endpoint.
type YaraScan struct {
	ID           string     `json:"id"`
	AgentID      string     `json:"agent_id"`
	Hostname     string     `json:"hostname,omitempty"`
	Paths        []string   `json:"paths"`
	RuleIDs      []string   `json:"rule_ids"`
	Origin       string     `json:"origin"`
	RequestedBy  string     `json:"requested_by"`
	RequestedAt  time.Time  `json:"requested_at"`
	Status       string     `json:"status"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
	FilesScanned int        `json:"files_scanned"`
	FilesSkipped int        `json:"files_skipped"`
	BytesScanned int64      `json:"bytes_scanned"`
	Matches      int        `json:"matches"`
	Truncated    bool       `json:"truncated"`
	Error        string     `json:"error,omitempty"`
	// ScheduleID names the schedule that started the scan, if one did.
	ScheduleID string `json:"schedule_id,omitempty"`
	// LeftOut says which of the rules and paths asked for were not sent
	// because the endpoint's agent is too old for them. Paths and RuleIDs
	// hold only what was sent.
	LeftOut string `json:"left_out,omitempty"`
	// Memory is true for a scan of process memory, which has no paths.
	// Processes are the names it was limited to; empty means all.
	Memory    bool     `json:"memory,omitempty"`
	Processes []string `json:"processes,omitempty"`
	// ProcessesPartial of the ProcessesScanned were not read completely.
	ProcessesScanned int `json:"processes_scanned,omitempty"`
	ProcessesPartial int `json:"processes_partial,omitempty"`
	// ProcessesSkipped counts the processes not read, by the reason.
	ProcessesSkipped map[string]int `json:"processes_skipped,omitempty"`
	// NotEvaluated lists the rules that could not be decided on some of the
	// files or processes. No match there means nothing.
	NotEvaluated []YaraNotEvaluated `json:"not_evaluated,omitempty"`
}

// YaraNotEvaluated is a rule a scan left undecided: the first reason met, on
// how many files or processes, and one of them.
type YaraNotEvaluated struct {
	RuleID  string `json:"rule_id"`
	Rule    string `json:"rule"`
	Reason  string `json:"reason"`
	Count   int    `json:"count"`
	Example string `json:"example,omitempty"`
}

func (s *Store) CreateYaraScan(ctx context.Context, sc YaraScan) error {
	if sc.Paths == nil {
		sc.Paths = []string{}
	}
	if sc.RuleIDs == nil {
		sc.RuleIDs = []string{}
	}
	if sc.Processes == nil {
		sc.Processes = []string{}
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO yara_scans (id, agent_id, paths, rule_ids, origin, requested_by, status, error, finished_at, schedule_id, left_out, memory, processes)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8, CASE WHEN $7 = 'failed' THEN now() END, $9, $10, $11, $12)`,
		sc.ID, sc.AgentID, sc.Paths, sc.RuleIDs, sc.Origin, sc.RequestedBy, sc.Status, sc.Error, sc.ScheduleID, sc.LeftOut, sc.Memory, sc.Processes)
	if err != nil {
		return fmt.Errorf("create yara scan: %w", err)
	}
	return nil
}

// SetYaraScanStatus records the agent's immediate answer (queued, or a
// refusal) for a scan that has not finished.
func (s *Store) SetYaraScanStatus(ctx context.Context, id, status, errText string) error {
	_, err := s.pool.Exec(ctx, `UPDATE yara_scans SET status = $2, error = $3,
  finished_at = CASE WHEN $2 IN ('failed', 'cancelled') THEN now() ELSE finished_at END
WHERE id = $1 AND finished_at IS NULL`, id, status, errText)
	if err != nil {
		return fmt.Errorf("update yara scan: %w", err)
	}
	return nil
}

// FailLostYaraScans closes the scans asked for before `before` that never
// reported, and returns how many. A report that still arrives replaces it.
func (s *Store) FailLostYaraScans(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE yara_scans SET status = 'failed', finished_at = now(),
  error = 'The endpoint never reported a result. Its agent may have restarted, or it was switched off.'
WHERE finished_at IS NULL AND requested_at < $1`, before)
	if err != nil {
		return 0, fmt.Errorf("close lost yara scans: %w", err)
	}
	return tag.RowsAffected(), nil
}

// FinishYaraScan records the report. A scan the server never asked for
// (an unknown ID from this agent) is refused, so a forged report cannot
// manufacture a scan history.
func (s *Store) FinishYaraScan(ctx context.Context, agentID string, sc YaraScan) (bool, error) {
	skipped, undecided := []byte("{}"), []byte("[]")
	if len(sc.ProcessesSkipped) > 0 {
		skipped, _ = json.Marshal(sc.ProcessesSkipped)
	}
	if len(sc.NotEvaluated) > 0 {
		undecided, _ = json.Marshal(sc.NotEvaluated)
	}
	tag, err := s.pool.Exec(ctx, `UPDATE yara_scans SET status = $3, finished_at = now(), files_scanned = $4,
  files_skipped = $5, bytes_scanned = $6, matches = $7, truncated = $8, error = $9,
  processes_scanned = $10, processes_partial = $11, processes_skipped = $12, not_evaluated = $13
WHERE id = $1 AND agent_id = $2`, sc.ID, agentID, sc.Status, sc.FilesScanned, sc.FilesSkipped, sc.BytesScanned,
		sc.Matches, sc.Truncated, sc.Error, sc.ProcessesScanned, sc.ProcessesPartial, skipped, undecided)
	if err != nil {
		return false, fmt.Errorf("finish yara scan: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

func (s *Store) GetYaraScan(ctx context.Context, id string) (*YaraScan, error) {
	list, err := s.listYaraScans(ctx, id, 1)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// CountYaraScans is how many scans ListYaraScans lists without a limit.
func (s *Store) CountYaraScans(ctx context.Context) (n int, err error) {
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM yara_scans`).Scan(&n); err != nil {
		return 0, fmt.Errorf("count yara scans: %w", err)
	}
	return n, nil
}

// ListYaraScans returns the most recent scans.
func (s *Store) ListYaraScans(ctx context.Context, limit int) ([]YaraScan, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	return s.listYaraScans(ctx, "", limit)
}

func (s *Store) listYaraScans(ctx context.Context, id string, limit int) ([]YaraScan, error) {
	rows, err := s.pool.Query(ctx, `
SELECT y.id, y.agent_id, coalesce(a.hostname, ''), y.paths, y.rule_ids, y.origin, y.requested_by, y.requested_at,
       y.status, y.finished_at, y.files_scanned, y.files_skipped, y.bytes_scanned, y.matches, y.truncated, y.error, y.schedule_id, y.left_out,
       y.memory, y.processes, y.processes_scanned, y.processes_partial, y.processes_skipped, y.not_evaluated
FROM yara_scans y LEFT JOIN agents a ON a.agent_id = y.agent_id
WHERE ($1 = '' OR y.id = $1)
ORDER BY y.requested_at DESC LIMIT $2`, id, limit)
	if err != nil {
		return nil, fmt.Errorf("list yara scans: %w", err)
	}
	defer rows.Close()
	out := []YaraScan{}
	for rows.Next() {
		var y YaraScan
		var skipped, undecided []byte
		if err := rows.Scan(&y.ID, &y.AgentID, &y.Hostname, &y.Paths, &y.RuleIDs, &y.Origin, &y.RequestedBy, &y.RequestedAt,
			&y.Status, &y.FinishedAt, &y.FilesScanned, &y.FilesSkipped, &y.BytesScanned, &y.Matches, &y.Truncated, &y.Error, &y.ScheduleID, &y.LeftOut,
			&y.Memory, &y.Processes, &y.ProcessesScanned, &y.ProcessesPartial, &skipped, &undecided); err != nil {
			return nil, fmt.Errorf("scan yara scan: %w", err)
		}
		_ = json.Unmarshal(skipped, &y.ProcessesSkipped)
		_ = json.Unmarshal(undecided, &y.NotEvaluated)
		out = append(out, y)
	}
	return out, rows.Err()
}

// PruneYaraScans drops scan history older than the given age.
func (s *Store) PruneYaraScans(ctx context.Context, olderThan time.Duration) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM yara_scans WHERE requested_at < now() - make_interval(secs => $1)`, olderThan.Seconds())
	return err
}
