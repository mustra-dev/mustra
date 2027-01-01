package store

import (
	"context"
	"fmt"
	"time"
)

// VulnAlertKey is one finding on one endpoint.
type VulnAlertKey struct {
	AgentID string
	VulnID  string
}

// AlertMatched is the VulnID of the mark that says whether all packages of an
// endpoint or image could be looked up: rank 1 once they were, 0 until then.
const AlertMatched = ""

// AlertMatchedEPEL is AlertMatched for its packages from EPEL, which come from
// a source of their own.
const AlertMatchedEPEL = "matched:epel"

// AlertMatchedKernel is AlertMatched for the signed kernels of Debian and
// Ubuntu, which releases before 1.42.0 did not match.
const AlertMatchedKernel = "matched:kernel"

// ListVulnAlerts returns the highest tier each finding has been announced at.
func (s *Store) ListVulnAlerts(ctx context.Context) (map[VulnAlertKey]int, error) {
	return s.listVulnAlerts(ctx, `SELECT agent_id, vuln_id, tier_rank FROM vuln_alerts`)
}

func (s *Store) listVulnAlerts(ctx context.Context, q string) (map[VulnAlertKey]int, error) {
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list vuln alerts: %w", err)
	}
	defer rows.Close()
	out := map[VulnAlertKey]int{}
	for rows.Next() {
		var k VulnAlertKey
		var rank int
		if err := rows.Scan(&k.AgentID, &k.VulnID, &rank); err != nil {
			return nil, fmt.Errorf("scan vuln alert: %w", err)
		}
		out[k] = rank
	}
	return out, rows.Err()
}

// ListImageVulnAlerts is ListVulnAlerts for container images; AgentID holds
// the image's key.
func (s *Store) ListImageVulnAlerts(ctx context.Context) (map[VulnAlertKey]int, error) {
	return s.listVulnAlerts(ctx, `SELECT image_key, vuln_id, tier_rank FROM image_vuln_alerts`)
}

// RecordVulnAlerts marks findings as present now and announced at a tier. A
// tier never goes down: a finding that fell and rose again is not news.
func (s *Store) RecordVulnAlerts(ctx context.Context, marks map[VulnAlertKey]int) error {
	return s.recordVulnAlerts(ctx, "vuln_alerts", "agent_id", marks)
}

// RecordImageVulnAlerts is RecordVulnAlerts for container images.
func (s *Store) RecordImageVulnAlerts(ctx context.Context, marks map[VulnAlertKey]int) error {
	return s.recordVulnAlerts(ctx, "image_vuln_alerts", "image_key", marks)
}

func (s *Store) recordVulnAlerts(ctx context.Context, table, column string, marks map[VulnAlertKey]int) error {
	if len(marks) == 0 {
		return nil
	}
	agents, vulns, ranks := make([]string, 0, len(marks)), make([]string, 0, len(marks)), make([]int32, 0, len(marks))
	for k, rank := range marks {
		agents, vulns, ranks = append(agents, k.AgentID), append(vulns, k.VulnID), append(ranks, int32(rank))
	}
	q := fmt.Sprintf(`
INSERT INTO %[1]s AS t (%[2]s, vuln_id, tier_rank, last_seen)
SELECT id, vuln_id, tier_rank, now() FROM unnest($1::text[], $2::text[], $3::int[]) AS m(id, vuln_id, tier_rank)
ON CONFLICT (%[2]s, vuln_id) DO UPDATE
   SET tier_rank = GREATEST(t.tier_rank, EXCLUDED.tier_rank), last_seen = now()`, table, column)
	if _, err := s.pool.Exec(ctx, q, agents, vulns, ranks); err != nil {
		return fmt.Errorf("record vuln alerts: %w", err)
	}
	return nil
}

// PruneVulnAlerts forgets findings of endpoints and images not seen since
// before. Nobody looks at those of a retired endpoint, so they are kept: what
// was announced for it is no news when it comes back.
func (s *Store) PruneVulnAlerts(ctx context.Context, before time.Time) error {
	for table, kept := range map[string]string{
		"vuln_alerts":       ` AND agent_id NOT IN (SELECT agent_id FROM agents WHERE NOT managed)`,
		"image_vuln_alerts": "",
	} {
		if _, err := s.pool.Exec(ctx, `DELETE FROM `+table+` WHERE last_seen < $1`+kept, before); err != nil {
			return fmt.Errorf("prune %s: %w", table, err)
		}
	}
	return nil
}
