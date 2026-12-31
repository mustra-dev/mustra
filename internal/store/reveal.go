package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/mustra-dev/mustra/internal/proto"
)

// RevealRule is what to look for, where, on which endpoints, how often.
// Roots are per OS because the places data lives are: a rule that says
// "every home directory" means /home on Linux, /Users on a Mac and
// C:\Users on Windows, and the console should not make an operator spell
// out all three.
type RevealRule struct {
	ID                 string                `json:"id"`
	Name               string                `json:"name" api:"required"`
	Description        string                `json:"description"`
	Kind               string                `json:"kind"` // rule | quick
	Enabled            bool                  `json:"enabled"`
	GroupIDs           []string              `json:"group_ids"`
	Roots              map[string][]string   `json:"roots" api:"required"` // os -> paths
	Exclude            []string              `json:"exclude"`
	Extensions         []string              `json:"extensions"`
	MaxSizeBytes       int64                 `json:"max_size_bytes"`
	ModifiedWithinDays int                   `json:"modified_within_days"`
	PatternIDs         []string              `json:"pattern_ids"`
	CustomPatterns     []proto.RevealPattern `json:"custom_patterns"`
	MinMatches         int                   `json:"min_matches"`
	// RequirePairs reports a file only when two of the rule's patterns
	// matched near each other; see proto.RevealPair.
	RequirePairs []proto.RevealPair `json:"require_pairs"`
	// PatternGroups reports a file only when all patterns of one group
	// matched, and passed their validators, near each other, in any order.
	// Needs agent 1.11.0: an older one is not sent the rule and is shown as
	// not supporting it.
	PatternGroups []proto.RevealGroup `json:"pattern_groups"`
	IntervalHours int                 `json:"interval_hours"`
	Snippets      bool                `json:"snippets"`
	CreatedBy     string              `json:"created_by" api:"readonly"`
	CreatedAt     time.Time           `json:"created_at" api:"readonly"`
	UpdatedAt     time.Time           `json:"updated_at" api:"readonly"`
}

const revealRuleColumns = `id, name, description, kind, enabled, group_ids, roots, exclude, extensions, max_size_bytes,
	modified_within_days, pattern_ids, custom_patterns, min_matches, require_pairs, interval_hours, snippets, created_by, created_at, updated_at, pattern_groups`

func scanRevealRule(row interface{ Scan(...any) error }) (RevealRule, error) {
	var r RevealRule
	var roots, custom, pairs, near []byte
	if err := row.Scan(&r.ID, &r.Name, &r.Description, &r.Kind, &r.Enabled, &r.GroupIDs, &roots, &r.Exclude, &r.Extensions, &r.MaxSizeBytes,
		&r.ModifiedWithinDays, &r.PatternIDs, &custom, &r.MinMatches, &pairs, &r.IntervalHours, &r.Snippets, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt, &near); err != nil {
		return r, err
	}
	_ = json.Unmarshal(roots, &r.Roots)
	_ = json.Unmarshal(custom, &r.CustomPatterns)
	_ = json.Unmarshal(pairs, &r.RequirePairs)
	_ = json.Unmarshal(near, &r.PatternGroups)
	if r.PatternGroups == nil {
		r.PatternGroups = []proto.RevealGroup{}
	}
	if r.RequirePairs == nil {
		r.RequirePairs = []proto.RevealPair{}
	}
	if r.Roots == nil {
		r.Roots = map[string][]string{}
	}
	for _, p := range []*[]string{&r.GroupIDs, &r.Exclude, &r.Extensions, &r.PatternIDs} {
		if *p == nil {
			*p = []string{}
		}
	}
	if r.CustomPatterns == nil {
		r.CustomPatterns = []proto.RevealPattern{}
	}
	return r, nil
}

func (s *Store) ListRevealRules(ctx context.Context) ([]RevealRule, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+revealRuleColumns+` FROM reveal_rules ORDER BY kind, name`)
	if err != nil {
		return nil, fmt.Errorf("list reveal rules: %w", err)
	}
	defer rows.Close()
	out := []RevealRule{}
	for rows.Next() {
		r, err := scanRevealRule(rows)
		if err != nil {
			return nil, fmt.Errorf("scan reveal rule: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetRevealRule(ctx context.Context, id string) (*RevealRule, error) {
	r, err := scanRevealRule(s.pool.QueryRow(ctx, `SELECT `+revealRuleColumns+` FROM reveal_rules WHERE id = $1`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("get reveal rule: %w", err)
	}
	return &r, nil
}

func (s *Store) UpsertRevealRule(ctx context.Context, r RevealRule) error {
	roots, _ := json.Marshal(r.Roots)
	custom, _ := json.Marshal(r.CustomPatterns)
	pairs, _ := json.Marshal(r.RequirePairs)
	if r.PatternGroups == nil {
		r.PatternGroups = []proto.RevealGroup{}
	}
	near, _ := json.Marshal(r.PatternGroups)
	if r.Kind == "" {
		r.Kind = "rule"
	}
	// A nil slice reaches Postgres as NULL and these columns are NOT NULL,
	// so a caller that simply omitted a field got a 500 about a constraint
	// rather than the empty list it plainly meant.
	for _, p := range []*[]string{&r.GroupIDs, &r.Exclude, &r.Extensions, &r.PatternIDs} {
		if *p == nil {
			*p = []string{}
		}
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO reveal_rules (`+revealRuleColumns+`)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,now(),now(),$19)
		ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, description=EXCLUDED.description, kind=EXCLUDED.kind, enabled=EXCLUDED.enabled,
		group_ids=EXCLUDED.group_ids, roots=EXCLUDED.roots, exclude=EXCLUDED.exclude, extensions=EXCLUDED.extensions,
		max_size_bytes=EXCLUDED.max_size_bytes, modified_within_days=EXCLUDED.modified_within_days, pattern_ids=EXCLUDED.pattern_ids,
		custom_patterns=EXCLUDED.custom_patterns, min_matches=EXCLUDED.min_matches, require_pairs=EXCLUDED.require_pairs, pattern_groups=EXCLUDED.pattern_groups,
		interval_hours=EXCLUDED.interval_hours, snippets=EXCLUDED.snippets, created_by=EXCLUDED.created_by, updated_at=now()`,
		r.ID, r.Name, r.Description, r.Kind, r.Enabled, r.GroupIDs, roots, r.Exclude, r.Extensions, r.MaxSizeBytes,
		r.ModifiedWithinDays, r.PatternIDs, custom, r.MinMatches, pairs, r.IntervalHours, r.Snippets, r.CreatedBy, near)
	if err != nil {
		return fmt.Errorf("upsert reveal rule: %w", err)
	}
	return nil
}

// DeleteRevealRule also takes the rule out of the rule sets.
func (s *Store) DeleteRevealRule(ctx context.Context, id string) error {
	return s.deleteReferenced(ctx, id, `DELETE FROM reveal_rules WHERE id = $1`,
		`UPDATE reveal_rule_sets SET rule_ids = array_remove(rule_ids, $1) WHERE $1 = ANY(rule_ids)`)
}

// deleteReferenced deletes a record and what names it elsewhere, in one
// transaction. schema.sql does the same for what older servers left behind.
func (s *Store) deleteReferenced(ctx context.Context, id string, queries ...string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	for _, q := range queries {
		if _, err := tx.Exec(ctx, q, id); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// RevealScan is one endpoint's latest run of one rule.
type RevealScan struct {
	RuleID       string     `json:"rule_id"`
	AgentID      string     `json:"agent_id"`
	Hostname     string     `json:"hostname,omitempty"`
	ScanID       string     `json:"scan_id"`
	DispatchedAt time.Time  `json:"dispatched_at"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	FinishedAt   *time.Time `json:"finished_at,omitempty"`
	FilesSeen    int        `json:"files_seen"`
	FilesScanned int        `json:"files_scanned"`
	FilesMatched int        `json:"files_matched"`
	Skipped      int        `json:"skipped"`
	// Unreadable counts documents whose text could not be read, or not all
	// of it: encrypted or image-only PDFs, damaged files. They were not
	// found clean.
	Unreadable int `json:"unreadable"`
	// FilesRead counts files whose content was read, FromIndex unchanged
	// files answered from the endpoint's index without reading them. Both
	// are 0 from agents before 1.15.0, which read every file.
	FilesRead int    `json:"files_read"`
	FromIndex int    `json:"from_index"`
	Truncated bool   `json:"truncated"`
	Error     string `json:"error,omitempty"`
	// Note is what the endpoint's agent was too old to look at.
	Note string `json:"note,omitempty"`
}

// MarkRevealDispatched records that a scan was sent, before any report
// exists, so the console can show "running" and the scheduler does not
// send it twice. note is what the endpoint was not asked to look at.
func (s *Store) MarkRevealDispatched(ctx context.Context, ruleID, agentID, scanID, note string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO reveal_scans (rule_id, agent_id, scan_id, dispatched_at, started_at, finished_at, error, note)
		VALUES ($1,$2,$3,now(),NULL,NULL,'',$4)
		ON CONFLICT (rule_id, agent_id) DO UPDATE SET scan_id=EXCLUDED.scan_id, dispatched_at=now(), started_at=NULL, finished_at=NULL, error='', note=EXCLUDED.note`,
		ruleID, agentID, scanID, note)
	return err
}

func (s *Store) ListRevealScans(ctx context.Context, ruleID string) ([]RevealScan, error) {
	rows, err := s.pool.Query(ctx, `SELECT r.rule_id, r.agent_id, coalesce(a.hostname, ''), r.scan_id, r.dispatched_at, r.started_at, r.finished_at,
		r.files_seen, r.files_scanned, r.files_matched, r.skipped, r.unreadable, r.files_read, r.from_index, r.truncated, r.error, r.note
		FROM reveal_scans r LEFT JOIN agents a ON a.agent_id = r.agent_id WHERE ($1 = '' OR r.rule_id = $1) ORDER BY r.dispatched_at DESC`, ruleID)
	if err != nil {
		return nil, fmt.Errorf("list reveal scans: %w", err)
	}
	defer rows.Close()
	out := []RevealScan{}
	for rows.Next() {
		var r RevealScan
		if err := rows.Scan(&r.RuleID, &r.AgentID, &r.Hostname, &r.ScanID, &r.DispatchedAt, &r.StartedAt, &r.FinishedAt,
			&r.FilesSeen, &r.FilesScanned, &r.FilesMatched, &r.Skipped, &r.Unreadable, &r.FilesRead, &r.FromIndex, &r.Truncated, &r.Error, &r.Note); err != nil {
			return nil, fmt.Errorf("scan reveal scan: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RecordRevealReport stores what an endpoint found: the scan's outcome,
// every match upserted with its first_seen preserved, and anything the
// previous run found that this one did not, removed -- a rescan is the
// whole truth about that endpoint for that rule.
//
// streamAt is when the report entered the agent stream; one older than the
// report already stored for the rule changes nothing. Zero for an outcome
// the server records itself, which always applies.
func (s *Store) RecordRevealReport(ctx context.Context, rep proto.RevealReport, streamAt time.Time) error {
	var at *time.Time
	if !streamAt.IsZero() {
		at = &streamAt
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// A scan sent again while the endpoint was away, or still busy with the
	// last one: the earlier report has findings worth keeping, but says
	// nothing about the scan that is under way.
	var late bool
	if at != nil {
		err := tx.QueryRow(ctx, `SELECT scan_id <> $3 AND finished_at IS NULL FROM reveal_scans WHERE rule_id = $1 AND agent_id = $2 FOR UPDATE`,
			rep.RuleID, rep.AgentID, rep.ScanID).Scan(&late)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("record reveal scan: %w", err)
		}
	}
	started, _ := time.Parse(time.RFC3339, rep.Started)
	finished, _ := time.Parse(time.RFC3339, rep.Finished)
	var tag pgconn.CommandTag
	if late {
		tag, err = tx.Exec(ctx, `UPDATE reveal_scans SET stream_at = $3::timestamptz WHERE rule_id = $1 AND agent_id = $2 AND NOT `+
			fmt.Sprintf(streamNewer, "stream_at", "$3::timestamptz"), rep.RuleID, rep.AgentID, at)
	} else {
		tag, err = tx.Exec(ctx, `INSERT INTO reveal_scans (rule_id, agent_id, scan_id, dispatched_at, started_at, finished_at, files_seen, files_scanned, files_matched, skipped, truncated, error, stream_at, unreadable, files_read, from_index)
		SELECT $1,$2,$3,now(),$4,$5,$6,$7,$8,$9,$10,$11,$12::timestamptz,$13,$14,$15 WHERE EXISTS (SELECT 1 FROM reveal_rules WHERE id = $1)
		ON CONFLICT (rule_id, agent_id) DO UPDATE SET scan_id=EXCLUDED.scan_id, started_at=EXCLUDED.started_at, finished_at=EXCLUDED.finished_at,
		files_seen=EXCLUDED.files_seen, files_scanned=EXCLUDED.files_scanned, files_matched=EXCLUDED.files_matched, skipped=EXCLUDED.skipped, unreadable=EXCLUDED.unreadable,
		files_read=EXCLUDED.files_read, from_index=EXCLUDED.from_index, truncated=EXCLUDED.truncated, error=EXCLUDED.error, stream_at=coalesce(EXCLUDED.stream_at, reveal_scans.stream_at)
		WHERE EXCLUDED.stream_at IS NULL OR NOT `+fmt.Sprintf(streamNewer, "reveal_scans.stream_at", "EXCLUDED.stream_at"),
			rep.RuleID, rep.AgentID, rep.ScanID, started, finished, rep.FilesSeen, rep.FilesScanned, rep.FilesMatched, rep.Skipped, rep.Truncated, rep.Error, at, rep.Unreadable, rep.FilesRead, rep.FromIndex)
	}
	if err != nil {
		return fmt.Errorf("record reveal scan: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return nil // superseded, or the rule is gone and its matches with it
	}
	now := time.Now().Truncate(time.Microsecond) // as Postgres keeps it: compared below
	for _, m := range rep.Matches {
		var modified *time.Time
		if t, err := time.Parse(time.RFC3339, m.Modified); err == nil {
			modified = &t
		}
		if _, err := tx.Exec(ctx, `INSERT INTO reveal_matches (rule_id, agent_id, path, pattern_id, count, confirmed, size, modified, snippet, first_seen, last_seen, sha256)
			SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$10,$11 WHERE EXISTS (SELECT 1 FROM reveal_rules WHERE id = $1)
			ON CONFLICT (rule_id, agent_id, path, pattern_id) DO UPDATE SET count=EXCLUDED.count, confirmed=EXCLUDED.confirmed, size=EXCLUDED.size,
			modified=EXCLUDED.modified, snippet=EXCLUDED.snippet, last_seen=EXCLUDED.last_seen, sha256=EXCLUDED.sha256`,
			rep.RuleID, rep.AgentID, m.Path, m.PatternID, m.Count, m.Confirmed, m.Size, modified, m.Snippet, now, m.SHA256); err != nil {
			return fmt.Errorf("record reveal match: %w", err)
		}
	}
	// A truncated scan did not see everything, so what it did not report
	// may still be there; only a complete scan retires old matches.
	if !rep.Truncated && rep.Error == "" {
		if _, err := tx.Exec(ctx, `DELETE FROM reveal_matches WHERE rule_id = $1 AND agent_id = $2 AND last_seen < $3`, rep.RuleID, rep.AgentID, now); err != nil {
			return fmt.Errorf("retire reveal matches: %w", err)
		}
	}
	// A label is about the content it was put on. One seen again is kept
	// alive; one whose file now has other content is dropped.
	if _, err := tx.Exec(ctx, `UPDATE reveal_labels b SET seen_at = now() FROM reveal_matches m
		WHERE m.rule_id = $1 AND m.agent_id = $2 AND m.last_seen = $3 AND b.agent_id = m.agent_id AND b.path = m.path AND b.sha256 = m.sha256`,
		rep.RuleID, rep.AgentID, now); err != nil {
		return fmt.Errorf("keep reveal labels: %w", err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM reveal_labels b USING reveal_matches m
		WHERE m.rule_id = $1 AND m.agent_id = $2 AND m.last_seen = $3 AND m.sha256 <> '' AND b.agent_id = m.agent_id AND b.path = m.path AND b.sha256 <> m.sha256`,
		rep.RuleID, rep.AgentID, now); err != nil {
		return fmt.Errorf("drop reveal labels: %w", err)
	}
	return tx.Commit(ctx)
}

// RevealMatch is one finding as the console lists it.
type RevealMatch struct {
	RuleID    string     `json:"rule_id"`
	RuleName  string     `json:"rule_name,omitempty"`
	AgentID   string     `json:"agent_id"`
	Hostname  string     `json:"hostname,omitempty"`
	OS        string     `json:"os,omitempty"`
	Path      string     `json:"path"`
	PatternID string     `json:"pattern_id"`
	Count     int        `json:"count"`
	Confirmed int        `json:"confirmed"`
	Size      int64      `json:"size"`
	Modified  *time.Time `json:"modified,omitempty"`
	Snippet   string     `json:"snippet,omitempty"`
	FirstSeen time.Time  `json:"first_seen"`
	LastSeen  time.Time  `json:"last_seen"`
	// SHA256 is of the file as it was searched; empty from agents before
	// 1.11.0. A label and a file action name it, so they apply to the file
	// that was found and no other.
	SHA256     string     `json:"sha256,omitempty"`
	Label      string     `json:"label,omitempty"` // an operator's classification of this file
	LabelNote  string     `json:"label_note,omitempty"`
	LabelledBy string     `json:"labelled_by,omitempty"`
	LabelledAt *time.Time `json:"labelled_at,omitempty"`
}

// RevealMatchFilter narrows a listing; empty fields match everything.
type RevealMatchFilter struct {
	RuleID, AgentID, PatternID string
	// Hostname is part of the endpoint's name, in any case.
	Hostname      string
	ConfirmedOnly bool
	Limit         int
	// Scope, unless nil, is the endpoints the reader may see. It is applied
	// before the limit, or other endpoints' matches would use it up.
	Scope []string
}

// ListRevealMatches lists findings, confirmed ones first, up to the filter's
// limit, and says how many there are.
func (s *Store) ListRevealMatches(ctx context.Context, f RevealMatchFilter) (matches []RevealMatch, total int, err error) {
	if f.Limit <= 0 || f.Limit > 5000 {
		f.Limit = 2000
	}
	rows, err := s.pool.Query(ctx, `SELECT m.rule_id, coalesce(r.name,''), m.agent_id, coalesce(a.hostname,''), coalesce(a.os,''), m.path, m.pattern_id,
		m.count, m.confirmed, m.size, m.modified, m.snippet, m.first_seen, m.last_seen, m.sha256,
		coalesce(b.label,''), coalesce(b.note,''), coalesce(b.set_by,''), b.set_at, count(*) OVER ()
		FROM reveal_matches m LEFT JOIN reveal_rules r ON r.id = m.rule_id LEFT JOIN agents a ON a.agent_id = m.agent_id
		LEFT JOIN reveal_labels b ON b.agent_id = m.agent_id AND b.path = m.path AND b.sha256 = m.sha256
		WHERE ($1 = '' OR m.rule_id = $1) AND ($2 = '' OR m.agent_id = $2) AND ($3 = '' OR m.pattern_id = $3) AND ($4 = false OR m.confirmed > 0)
		AND ($6::text[] IS NULL OR m.agent_id = ANY($6)) AND strpos(lower(coalesce(a.hostname, m.agent_id)), lower($7)) > 0
		ORDER BY m.confirmed DESC, m.last_seen DESC LIMIT $5`, f.RuleID, f.AgentID, f.PatternID, f.ConfirmedOnly, f.Limit, f.Scope, f.Hostname)
	if err != nil {
		return nil, 0, fmt.Errorf("list reveal matches: %w", err)
	}
	defer rows.Close()
	out := []RevealMatch{}
	for rows.Next() {
		var m RevealMatch
		if err := rows.Scan(&m.RuleID, &m.RuleName, &m.AgentID, &m.Hostname, &m.OS, &m.Path, &m.PatternID, &m.Count, &m.Confirmed, &m.Size, &m.Modified, &m.Snippet, &m.FirstSeen, &m.LastSeen, &m.SHA256,
			&m.Label, &m.LabelNote, &m.LabelledBy, &m.LabelledAt, &total); err != nil {
			return nil, 0, fmt.Errorf("scan reveal match: %w", err)
		}
		out = append(out, m)
	}
	return out, total, rows.Err()
}

// RevealSummary is the overview page's numbers.
type RevealSummary struct {
	EndpointsWithConfirmed   int            `json:"endpoints_with_confirmed"`
	EndpointsWithUnconfirmed int            `json:"endpoints_with_unconfirmed"`
	EndpointsScanned         int            `json:"endpoints_scanned"` // endpoints with a scan that ran to the end, for any rule
	EndpointsRunning         int            `json:"endpoints_running"`
	FilesMatched             int            `json:"files_matched"`
	ConfirmedFiles           int            `json:"confirmed_files"`
	ByPattern                map[string]int `json:"by_pattern"`  // confirmed files per pattern
	ByEndpoint               map[string]int `json:"by_endpoint"` // confirmed files per hostname
	ByRule                   map[string]int `json:"by_rule"`     // confirmed files per rule ID
}

// RevealSummary counts what scans found. scope, unless nil, is the endpoints
// the reader may see; nothing of another one is counted or named.
func (s *Store) RevealSummary(ctx context.Context, scope []string) (RevealSummary, error) {
	out := RevealSummary{ByPattern: map[string]int{}, ByEndpoint: map[string]int{}, ByRule: map[string]int{}}
	const matches = `(SELECT * FROM reveal_matches WHERE $1::text[] IS NULL OR agent_id = ANY($1))`
	const scans = `(SELECT * FROM reveal_scans WHERE $1::text[] IS NULL OR agent_id = ANY($1))`
	err := s.pool.QueryRow(ctx, `SELECT
		(SELECT count(DISTINCT agent_id) FROM `+matches+` x WHERE confirmed > 0),
		(SELECT count(DISTINCT agent_id) FROM `+matches+` m WHERE confirmed = 0 AND NOT EXISTS (SELECT 1 FROM `+matches+` c WHERE c.agent_id = m.agent_id AND c.confirmed > 0)),
		-- A scan with an error never ran: the endpoint refused the command
		-- (an agent older than Reveal) or could not compile the patterns.
		-- reveal_scans keeps a deleted endpoint's rows; the tile divides by
		-- the endpoints enrolled now.
		(SELECT count(DISTINCT agent_id) FROM `+scans+` x WHERE finished_at IS NOT NULL AND error = ''
		   AND agent_id IN (SELECT agent_id FROM agents)),
		(SELECT count(DISTINCT agent_id) FROM `+scans+` x WHERE finished_at IS NULL AND dispatched_at > now() - interval '1 hour'),
		(SELECT count(DISTINCT (agent_id, path)) FROM `+matches+` x),
		(SELECT count(DISTINCT (agent_id, path)) FROM `+matches+` x WHERE confirmed > 0)`, scope).
		Scan(&out.EndpointsWithConfirmed, &out.EndpointsWithUnconfirmed, &out.EndpointsScanned, &out.EndpointsRunning, &out.FilesMatched, &out.ConfirmedFiles)
	if err != nil {
		return out, fmt.Errorf("reveal summary: %w", err)
	}
	rows, err := s.pool.Query(ctx, `SELECT pattern_id, count(DISTINCT (agent_id, path)) FROM `+matches+` x WHERE confirmed > 0 GROUP BY pattern_id`, scope)
	if err == nil {
		for rows.Next() {
			var k string
			var n int
			if rows.Scan(&k, &n) == nil {
				out.ByPattern[k] = n
			}
		}
		rows.Close()
	}
	rows, err = s.pool.Query(ctx, `SELECT rule_id, count(DISTINCT (agent_id, path)) FROM `+matches+` x WHERE confirmed > 0 GROUP BY rule_id`, scope)
	if err == nil {
		for rows.Next() {
			var k string
			var n int
			if rows.Scan(&k, &n) == nil {
				out.ByRule[k] = n
			}
		}
		rows.Close()
	}
	rows, err = s.pool.Query(ctx, `SELECT coalesce(a.hostname, m.agent_id), count(DISTINCT m.path) FROM `+matches+` m LEFT JOIN agents a ON a.agent_id = m.agent_id WHERE m.confirmed > 0 GROUP BY 1 ORDER BY 2 DESC LIMIT 12`, scope)
	if err == nil {
		for rows.Next() {
			var k string
			var n int
			if rows.Scan(&k, &n) == nil {
				out.ByEndpoint[k] = n
			}
		}
		rows.Close()
	}
	return out, nil
}

// PurgeOrphanedRevealMatches drops the findings of endpoints that are gone.
// reveal_matches has no reference to agents, so removing a retired endpoint
// left its findings, snippets included, counted and listed for good.
func (s *Store) PurgeOrphanedRevealMatches(ctx context.Context) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM reveal_matches m WHERE NOT EXISTS (SELECT 1 FROM agents a WHERE a.agent_id = m.agent_id)`)
	if err != nil {
		return 0, fmt.Errorf("purge reveal findings of deleted endpoints: %w", err)
	}
	return tag.RowsAffected(), nil
}

// PurgeQuickSearches drops ad-hoc searches older than a day, with their
// results: they were a question, not a policy.
func (s *Store) PurgeQuickSearches(ctx context.Context, olderThan time.Duration) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM reveal_rules WHERE kind = 'quick' AND created_at < now() - $1::interval`, fmt.Sprintf("%d seconds", int(olderThan.Seconds())))
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// RevealRuleSet is a compliance regime as an operator works in it: a few
// rules aimed at a few groups, turned on or off as one thing. Rules remain
// the unit of scanning; the set is the unit of deciding.
type RevealRuleSet struct {
	ID          string    `json:"id"`
	Name        string    `json:"name" api:"required"`
	Regime      string    `json:"regime"`
	Description string    `json:"description"`
	RuleIDs     []string  `json:"rule_ids" api:"required"`
	GroupIDs    []string  `json:"group_ids"`
	Enabled     bool      `json:"enabled"`
	CreatedBy   string    `json:"created_by" api:"readonly"`
	CreatedAt   time.Time `json:"created_at" api:"readonly"`
	UpdatedAt   time.Time `json:"updated_at" api:"readonly"`
}

const revealRuleSetColumns = `id, name, regime, description, rule_ids, group_ids, enabled, created_by, created_at, updated_at`

func (s *Store) ListRevealRuleSets(ctx context.Context) ([]RevealRuleSet, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+revealRuleSetColumns+` FROM reveal_rule_sets ORDER BY lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list reveal rule sets: %w", err)
	}
	defer rows.Close()
	out := []RevealRuleSet{}
	for rows.Next() {
		var r RevealRuleSet
		if err := rows.Scan(&r.ID, &r.Name, &r.Regime, &r.Description, &r.RuleIDs, &r.GroupIDs, &r.Enabled, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan reveal rule set: %w", err)
		}
		if r.RuleIDs == nil {
			r.RuleIDs = []string{}
		}
		if r.GroupIDs == nil {
			r.GroupIDs = []string{}
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) GetRevealRuleSet(ctx context.Context, id string) (*RevealRuleSet, error) {
	list, err := s.ListRevealRuleSets(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].ID == id {
			return &list[i], nil
		}
	}
	return nil, nil
}

func (s *Store) UpsertRevealRuleSet(ctx context.Context, r RevealRuleSet) error {
	if r.RuleIDs == nil {
		r.RuleIDs = []string{}
	}
	if r.GroupIDs == nil {
		r.GroupIDs = []string{}
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO reveal_rule_sets (`+revealRuleSetColumns+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,now(),now())
		ON CONFLICT (id) DO UPDATE SET name=EXCLUDED.name, regime=EXCLUDED.regime, description=EXCLUDED.description,
		rule_ids=EXCLUDED.rule_ids, group_ids=EXCLUDED.group_ids, enabled=EXCLUDED.enabled, updated_at=now()`,
		r.ID, r.Name, r.Regime, r.Description, r.RuleIDs, r.GroupIDs, r.Enabled, r.CreatedBy)
	if err != nil {
		return fmt.Errorf("upsert reveal rule set: %w", err)
	}
	return nil
}

func (s *Store) DeleteRevealRuleSet(ctx context.Context, id string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM reveal_rule_sets WHERE id = $1`, id)
	return err
}

// RevealLevels is what each endpoint's agent reports its Reveal scans
// understand (proto.AgentSettings.RevealLevel), for those that report it.
func (s *Store) RevealLevels(ctx context.Context) (map[string]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent_id, settings->'reveal_level' FROM agents WHERE jsonb_typeof(settings->'reveal_level') = 'number'`)
	if err != nil {
		return nil, fmt.Errorf("reveal levels: %w", err)
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, fmt.Errorf("scan reveal level: %w", err)
		}
		var level int
		if json.Unmarshal(raw, &level) == nil {
			out[id] = level
		}
	}
	return out, rows.Err()
}

// RevealIndexHolders lists the endpoints that report an index of earlier Reveal
// scans (proto.AgentSettings.RevealIndex).
func (s *Store) RevealIndexHolders(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent_id FROM agents WHERE settings->'reveal_index' = 'true'::jsonb`)
	if err != nil {
		return nil, fmt.Errorf("reveal index holders: %w", err)
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, fmt.Errorf("reveal index holders: %w", err)
	}
	return ids, nil
}
