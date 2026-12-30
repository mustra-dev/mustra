package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// FindingTable is a table of findings that somebody acknowledges one by one.
type FindingTable string

const (
	IOCFindings      FindingTable = "ioc_findings"
	SignalFindings   FindingTable = "signal_findings"
	RuleFindings     FindingTable = "rule_findings"
	IntegrityChanges FindingTable = "integrity_changes"
)

// FindingAgentID is the endpoint a finding is about, or "" when there is no
// such finding. id is an int64 for IntegrityChanges and a string otherwise.
func (s *Store) FindingAgentID(ctx context.Context, table FindingTable, id any) (string, error) {
	var agentID string
	err := s.pool.QueryRow(ctx, `SELECT agent_id FROM `+string(table)+` WHERE id = $1`, id).Scan(&agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("find the endpoint of a finding: %w", err)
	}
	return agentID, nil
}
