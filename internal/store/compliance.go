package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Compliance results, one row per (endpoint, check).
//
// Stored as results rather than as a score: a score is derivable from
// results and results are not derivable from a score, and the question
// people actually ask is "which machines fail this check", not "what is
// our number".

type ComplianceResult struct {
	AgentID   string    `json:"agent_id"`
	Hostname  string    `json:"hostname"`
	PolicyID  string    `json:"policy_id"`
	CheckID   string    `json:"check_id"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	State     string    `json:"state"` // pass | fail | unknown
	Detail    string    `json:"detail"`
	CheckedAt time.Time `json:"checked_at"`
}

// ReplaceComplianceResults overwrites one endpoint's results for one
// policy. Replacing rather than appending is what makes a fixed check stop
// being reported, instead of lingering from an older run.
func (s *Store) ReplaceComplianceResults(ctx context.Context, agentID, policyID string, rows []ComplianceResult) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin replace compliance results: %w", err)
	}
	defer tx.Rollback(ctx)
	// A run takes minutes, and the policy may have been deleted meanwhile:
	// its results went with it, and these would stay for good.
	var one int
	err = tx.QueryRow(ctx, `SELECT 1 FROM compliance_policies WHERE id = $1 FOR SHARE`, policyID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("the policy was deleted")
	}
	if err != nil {
		return fmt.Errorf("read the policy of compliance results: %w", err)
	}
	if _, err := tx.Exec(ctx,
		`DELETE FROM compliance_results WHERE agent_id = $1 AND policy_id = $2`, agentID, policyID); err != nil {
		return fmt.Errorf("clear compliance results: %w", err)
	}
	for _, r := range rows {
		makeStorable(&r.CheckID, &r.Title, &r.Severity, &r.State, &r.Detail)
		if _, err := tx.Exec(ctx, `
INSERT INTO compliance_results (agent_id, policy_id, check_id, title, severity, state, detail, checked_at)
VALUES ($1,$2,$3,$4,$5,$6,$7, now())`,
			agentID, policyID, r.CheckID, r.Title, r.Severity, r.State, r.Detail); err != nil {
			return fmt.Errorf("insert compliance result: %w", err)
		}
	}
	return tx.Commit(ctx)
}

// ListComplianceResults returns every result, in an order that is the same
// each time. By bytes: in the database's language the sort takes three times
// as long.
func (s *Store) ListComplianceResults(ctx context.Context) ([]ComplianceResult, error) {
	rows, err := s.pool.Query(ctx, `
SELECT c.agent_id, coalesce(a.hostname,''), c.policy_id, c.check_id, c.title,
       c.severity, c.state, c.detail, c.checked_at
FROM compliance_results c JOIN agents a ON a.agent_id = c.agent_id
WHERE NOT `+goneAgent(1)+`
ORDER BY c.state COLLATE "C", c.severity COLLATE "C", c.check_id COLLATE "C",
         c.agent_id COLLATE "C", c.policy_id COLLATE "C"`, presenceKeptOffline)
	if err != nil {
		return nil, fmt.Errorf("list compliance results: %w", err)
	}
	defer rows.Close()
	var out []ComplianceResult
	for rows.Next() {
		var r ComplianceResult
		if err := rows.Scan(&r.AgentID, &r.Hostname, &r.PolicyID, &r.CheckID, &r.Title,
			&r.Severity, &r.State, &r.Detail, &r.CheckedAt); err != nil {
			return nil, fmt.Errorf("scan compliance result: %w", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ComplianceTitle is a check's title in one policy. Exceptions go by title.
type ComplianceTitle struct{ PolicyID, Title string }

// ComplianceTitles lists the titles that have results, for one endpoint or,
// without an agentID, for all.
func (s *Store) ComplianceTitles(ctx context.Context, agentID string) ([]ComplianceTitle, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT policy_id, title FROM compliance_results WHERE $1 = '' OR agent_id = $1`, agentID)
	if err != nil {
		return nil, fmt.Errorf("compliance titles: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ComplianceTitle])
}

// ComplianceCount is how many of an endpoint's results under one policy say
// the same. Title is only set for those asked for by title.
type ComplianceCount struct {
	AgentID, PolicyID, Title, Severity, State string
	Count                                     int
	CheckedAt                                 time.Time
}

// CountComplianceResults counts results, a fraction of the rows that
// ListComplianceResults reads. Those with one of the titles are counted by
// title, as what an exception covers depends on it.
func (s *Store) CountComplianceResults(ctx context.Context, agentID string, byTitle []ComplianceTitle) ([]ComplianceCount, error) {
	policies, titles := splitTitles(byTitle)
	rows, err := s.pool.Query(ctx, `
SELECT c.agent_id, c.policy_id, coalesce(t.title, ''), c.severity, c.state, count(*), max(c.checked_at)
FROM compliance_results c
LEFT JOIN (SELECT DISTINCT * FROM unnest($2::text[], $3::text[]) AS u(policy_id, title)) t ON t.policy_id = c.policy_id AND t.title = c.title
JOIN agents a ON a.agent_id = c.agent_id
WHERE c.agent_id = $1 OR $1 = '' AND NOT `+goneAgent(4)+`
GROUP BY 1, 2, 3, 4, 5`, agentID, policies, titles, presenceKeptOffline)
	if err != nil {
		return nil, fmt.Errorf("count compliance results: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ComplianceCount])
}

// ComplianceResultsToAct are the first results that do not pass, in the order
// of ListComplianceResults, without those of the titles left out.
func (s *Store) ComplianceResultsToAct(ctx context.Context, agentID string, leaveOut []ComplianceTitle, limit int) ([]ComplianceResult, error) {
	policies, titles := splitTitles(leaveOut)
	rows, err := s.pool.Query(ctx, `
SELECT c.agent_id, coalesce(a.hostname,''), c.policy_id, c.check_id, c.title,
       c.severity, c.state, c.detail, c.checked_at
FROM compliance_results c JOIN agents a ON a.agent_id = c.agent_id
WHERE c.state <> 'pass' AND (c.agent_id = $1 OR $1 = '' AND NOT `+goneAgent(5)+`)
  AND NOT EXISTS (SELECT 1 FROM unnest($2::text[], $3::text[]) AS u(policy_id, title) WHERE u.policy_id = c.policy_id AND u.title = c.title)
ORDER BY c.state COLLATE "C", c.severity COLLATE "C", c.check_id COLLATE "C",
         c.agent_id COLLATE "C", c.policy_id COLLATE "C"
LIMIT $4`, agentID, policies, titles, limit, presenceKeptOffline)
	if err != nil {
		return nil, fmt.Errorf("compliance results to act on: %w", err)
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ComplianceResult])
}

func splitTitles(list []ComplianceTitle) (policies, titles []string) {
	for _, t := range list {
		policies, titles = append(policies, t.PolicyID), append(titles, t.Title)
	}
	return policies, titles
}

// CompliancePolicy is a named set of checks. Imported policies keep their
// source so it is always clear where a check came from.
type CompliancePolicy struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	OS     string `json:"os"`
	Source string `json:"source"` // builtin | imported
	// Checks is omitted when empty, which is how the list endpoint drops
	// it: the policies list shows a name, a platform and a count, and
	// shipping every CIS rule of every policy to draw that was 2.6 MB per
	// page load.
	Checks     json.RawMessage `json:"checks,omitempty"`
	CheckCount int             `json:"check_count"`
	CreatedAt  time.Time       `json:"created_at"`
	CreatedBy  string          `json:"created_by"`
}

func (s *Store) ListCompliancePolicies(ctx context.Context) ([]CompliancePolicy, error) {
	rows, err := s.pool.Query(ctx, `
SELECT id, name, os, source, checks, created_at, created_by
FROM compliance_policies ORDER BY lower(name)`)
	if err != nil {
		return nil, fmt.Errorf("list compliance policies: %w", err)
	}
	defer rows.Close()
	var out []CompliancePolicy
	for rows.Next() {
		var p CompliancePolicy
		var checks []byte
		if err := rows.Scan(&p.ID, &p.Name, &p.OS, &p.Source, &checks, &p.CreatedAt, &p.CreatedBy); err != nil {
			return nil, fmt.Errorf("scan compliance policy: %w", err)
		}
		var parsed []map[string]any
		_ = json.Unmarshal(checks, &parsed)
		p.CheckCount = len(parsed)
		// Deliberately not p.Checks: a listing wants the count, and the
		// rules themselves are fetched with the policy when something
		// actually needs to run or edit them.
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Store) GetCompliancePolicy(ctx context.Context, id string) (*CompliancePolicy, error) {
	var p CompliancePolicy
	var checks []byte
	err := s.pool.QueryRow(ctx, `
SELECT id, name, os, source, checks, created_at, created_by FROM compliance_policies WHERE id = $1`, id).
		Scan(&p.ID, &p.Name, &p.OS, &p.Source, &checks, &p.CreatedAt, &p.CreatedBy)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get compliance policy: %w", err)
	}
	p.Checks = checks
	return &p, nil
}

func (s *Store) UpsertCompliancePolicy(ctx context.Context, p CompliancePolicy) error {
	_, err := s.pool.Exec(ctx, `
INSERT INTO compliance_policies (id, name, os, source, checks, created_by) VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (id) DO UPDATE SET name = EXCLUDED.name, os = EXCLUDED.os,
  source = EXCLUDED.source, checks = EXCLUDED.checks`,
		p.ID, p.Name, p.OS, p.Source, []byte(p.Checks), p.CreatedBy)
	if err != nil {
		return fmt.Errorf("upsert compliance policy: %w", err)
	}
	return nil
}

// DeleteCompliancePolicy removes a policy with its results and scores: left
// behind, they would count in every total and never be checked again.
func (s *Store) DeleteCompliancePolicy(ctx context.Context, id string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin delete compliance policy: %w", err)
	}
	defer tx.Rollback(ctx)
	// The policy first: a run storing its results holds it until it is done.
	for _, q := range []string{
		`DELETE FROM compliance_policies WHERE id = $1`,
		`DELETE FROM compliance_results WHERE policy_id = $1`,
		`DELETE FROM compliance_scores WHERE policy_id = $1`,
	} {
		if _, err := tx.Exec(ctx, q, id); err != nil {
			return fmt.Errorf("delete compliance policy: %w", err)
		}
	}
	return tx.Commit(ctx)
}

// DropComplianceResults removes one endpoint's results of the policies named.
func (s *Store) DropComplianceResults(ctx context.Context, agentID string, policyIDs []string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM compliance_results WHERE agent_id = $1 AND policy_id = ANY($2)`, agentID, nonNilStrings(policyIDs)); err != nil {
		return fmt.Errorf("drop compliance results: %w", err)
	}
	return nil
}

// ComplianceScore is one endpoint's hardening score against one policy on
// one day.
type ComplianceScore struct {
	AgentID  string    `json:"agent_id"`
	PolicyID string    `json:"policy_id"`
	Day      time.Time `json:"day"`
	Score    float64   `json:"score"`
	Pass     int       `json:"pass"`
	Fail     int       `json:"fail"`
	Unknown  int       `json:"unknown"`
}

func (s *Store) RecordComplianceScore(ctx context.Context, c ComplianceScore) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO compliance_scores (agent_id, policy_id, day, score, pass, fail, unknown)
		VALUES ($1,$2,current_date,$3,$4,$5,$6)
		ON CONFLICT (agent_id, policy_id, day) DO UPDATE SET score = $3, pass = $4, fail = $5, unknown = $6`,
		c.AgentID, c.PolicyID, c.Score, c.Pass, c.Fail, c.Unknown)
	if err != nil {
		return fmt.Errorf("record compliance score: %w", err)
	}
	return nil
}

// ComplianceScoreHistory returns the last days of scores, oldest first.
// With an agentID, only that endpoint's.
func (s *Store) ComplianceScoreHistory(ctx context.Context, days int, agentID string) ([]ComplianceScore, error) {
	rows, err := s.pool.Query(ctx, `SELECT agent_id, policy_id, day, score, pass, fail, unknown FROM compliance_scores
		WHERE day > current_date - $1::int AND ($2 = '' OR agent_id = $2) ORDER BY day`, days, agentID)
	if err != nil {
		return nil, fmt.Errorf("compliance score history: %w", err)
	}
	defer rows.Close()
	var out []ComplianceScore
	for rows.Next() {
		var c ComplianceScore
		if err := rows.Scan(&c.AgentID, &c.PolicyID, &c.Day, &c.Score, &c.Pass, &c.Fail, &c.Unknown); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ComplianceResultsFor returns one endpoint's results, optionally for one
// policy, worst first.
func (s *Store) ComplianceResultsFor(ctx context.Context, agentID, policyID string) ([]ComplianceResult, error) {
	rows, err := s.pool.Query(ctx, `
SELECT c.agent_id, coalesce(a.hostname,''), c.policy_id, c.check_id, c.title, c.severity, c.state, c.detail, c.checked_at
FROM compliance_results c LEFT JOIN agents a ON a.agent_id = c.agent_id
WHERE c.agent_id = $1 AND ($2 = '' OR c.policy_id = $2)
ORDER BY CASE c.state WHEN 'fail' THEN 0 WHEN 'unknown' THEN 1 ELSE 2 END,
         CASE c.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, c.check_id`, agentID, policyID)
	if err != nil {
		return nil, fmt.Errorf("compliance results for endpoint: %w", err)
	}
	defer rows.Close()
	var out []ComplianceResult
	for rows.Next() {
		var r ComplianceResult
		if err := rows.Scan(&r.AgentID, &r.Hostname, &r.PolicyID, &r.CheckID, &r.Title, &r.Severity, &r.State, &r.Detail, &r.CheckedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
