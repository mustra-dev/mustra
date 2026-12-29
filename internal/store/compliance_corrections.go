package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ComplianceCorrection replaces the rules of one check of one benchmark,
// for a rule that is wrong as published. It keeps what the check said when
// it was written: once the benchmark says something else, the correction no
// longer applies until somebody looks at it again.
type ComplianceCorrection struct {
	PolicyID  string   `json:"policy_id"`
	CheckID   string   `json:"check_id"`
	Title     string   `json:"title"`
	Condition string   `json:"condition"` // all | any | none
	Rules     []string `json:"rules"`
	// OriginalCondition and OriginalRules are what it replaced.
	OriginalCondition string    `json:"original_condition"`
	OriginalRules     []string  `json:"original_rules"`
	Reason            string    `json:"reason"`
	CreatedBy         string    `json:"created_by"`
	CreatedAt         time.Time `json:"created_at"`
}

const complianceCorrectionColumns = `policy_id, check_id, title, condition, rules, original_condition, original_rules, reason, created_by, created_at`

func scanComplianceCorrection(row interface{ Scan(...any) error }) (ComplianceCorrection, error) {
	var c ComplianceCorrection
	var rules, original []byte
	if err := row.Scan(&c.PolicyID, &c.CheckID, &c.Title, &c.Condition, &rules, &c.OriginalCondition, &original, &c.Reason, &c.CreatedBy, &c.CreatedAt); err != nil {
		return c, err
	}
	if err := json.Unmarshal(rules, &c.Rules); err != nil {
		return c, err
	}
	return c, json.Unmarshal(original, &c.OriginalRules)
}

// ListComplianceCorrections returns one benchmark's corrections, or every
// one when policyID is empty.
func (s *Store) ListComplianceCorrections(ctx context.Context, policyID string) ([]ComplianceCorrection, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+complianceCorrectionColumns+` FROM compliance_corrections
WHERE $1 = '' OR policy_id = $1 ORDER BY title, policy_id, check_id`, policyID)
	if err != nil {
		return nil, fmt.Errorf("list compliance corrections: %w", err)
	}
	defer rows.Close()
	out := []ComplianceCorrection{}
	for rows.Next() {
		c, err := scanComplianceCorrection(rows)
		if err != nil {
			return nil, fmt.Errorf("scan compliance correction: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) SaveComplianceCorrection(ctx context.Context, c ComplianceCorrection) (ComplianceCorrection, error) {
	rules, err := json.Marshal(c.Rules)
	if err != nil {
		return c, err
	}
	original, err := json.Marshal(c.OriginalRules)
	if err != nil {
		return c, err
	}
	out, err := scanComplianceCorrection(s.pool.QueryRow(ctx, `INSERT INTO compliance_corrections (`+complianceCorrectionColumns+`)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,now())
ON CONFLICT (policy_id, check_id) DO UPDATE SET title = EXCLUDED.title, condition = EXCLUDED.condition, rules = EXCLUDED.rules,
  original_condition = EXCLUDED.original_condition, original_rules = EXCLUDED.original_rules, reason = EXCLUDED.reason,
  created_by = EXCLUDED.created_by, created_at = now()
RETURNING `+complianceCorrectionColumns,
		c.PolicyID, c.CheckID, c.Title, c.Condition, rules, c.OriginalCondition, original, c.Reason, c.CreatedBy))
	if err != nil {
		return c, fmt.Errorf("save compliance correction: %w", err)
	}
	return out, nil
}

// DeleteComplianceCorrection returns what it removed, or nil.
func (s *Store) DeleteComplianceCorrection(ctx context.Context, policyID, checkID string) (*ComplianceCorrection, error) {
	c, err := scanComplianceCorrection(s.pool.QueryRow(ctx, `DELETE FROM compliance_corrections WHERE policy_id = $1 AND check_id = $2
RETURNING `+complianceCorrectionColumns, policyID, checkID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("delete compliance correction: %w", err)
	}
	return &c, nil
}
