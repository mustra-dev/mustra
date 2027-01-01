package server

// Corrected benchmark checks. Imported benchmarks hold hundreds of rules
// written by somebody else, and a few are wrong: a path one distribution
// keeps elsewhere, a regular expression that never matches. Such a check
// fails, or passes, everywhere whatever the machine looks like, and an
// exception only hides it. A correction replaces the rules of one check in
// one benchmark, with a reason, and everything that runs the benchmark's
// rules (scans, and Enforce settings made from its checks) uses them.
//
// The benchmark itself is stored as imported. A correction applies only
// while the benchmark still says what it was written against, so importing
// a version that fixes the check is never overridden by an old correction:
// it is reported as outdated and the benchmark's own rules are used.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/scarules"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

const (
	maxCorrectionRules   = 50
	maxCorrectionRuleLen = 4096
)

// checkCondition is a check's condition as the evaluator reads it: anything
// it does not know is "all".
func checkCondition(condition string) string {
	c := strings.ToLower(strings.TrimSpace(condition))
	if c != "any" && c != "none" {
		return "all"
	}
	return c
}

// correctionApplies reports whether the check still says what the
// correction replaced.
func correctionApplies(c store.ComplianceCorrection, check proto.ComplianceCheck) bool {
	return checkCondition(check.Condition) == checkCondition(c.OriginalCondition) && slices.Equal(check.Rules, c.OriginalRules)
}

// applyCorrections puts corrected rules in place of the checks' own.
func applyCorrections(checks []proto.ComplianceCheck, corrections []store.ComplianceCorrection) {
	byCheck := map[string]store.ComplianceCorrection{}
	for _, c := range corrections {
		byCheck[c.CheckID] = c
	}
	for i := range checks {
		if c, ok := byCheck[checks[i].ID]; ok && correctionApplies(c, checks[i]) {
			checks[i].Condition, checks[i].Rules = c.Condition, c.Rules
		}
	}
}

// benchmark loads a benchmark and its checks with the corrections applied,
// or nil when there is none. When the corrections cannot be read it fails:
// running rules known to be wrong would record results somebody has already
// said not to trust.
func (s *Server) benchmark(ctx context.Context, id string) (*store.CompliancePolicy, []proto.ComplianceCheck, error) {
	p, err := s.store.GetCompliancePolicy(ctx, id)
	if err != nil || p == nil {
		return nil, nil, err
	}
	var checks []proto.ComplianceCheck
	if err := json.Unmarshal(p.Checks, &checks); err != nil {
		return nil, nil, fmt.Errorf("%s has checks that cannot be read: %w", p.Name, err)
	}
	corrections, err := s.store.ListComplianceCorrections(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	applyCorrections(checks, corrections)
	return p, checks, nil
}

// correctionView is a correction and whether it is in use.
type correctionView struct {
	store.ComplianceCorrection
	PolicyName string `json:"policy_name"`
	// Applied is false when the benchmark no longer says what the
	// correction replaced, or no longer has the check: its own rules are
	// used until the correction is saved again or removed.
	Applied bool `json:"applied"`
}

type listComplianceCorrectionsResponse struct {
	Corrections []correctionView `json:"corrections"`
}

// GET /api/compliance/corrections
func (s *Server) handleListComplianceCorrections(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.ListComplianceCorrections(r.Context(), "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := listComplianceCorrectionsResponse{Corrections: []correctionView{}}
	names := map[string]string{}
	checks := map[string]map[string]proto.ComplianceCheck{}
	for _, c := range list {
		if checks[c.PolicyID] == nil {
			byID := map[string]proto.ComplianceCheck{}
			p, err := s.store.GetCompliancePolicy(r.Context(), c.PolicyID)
			if err == nil && p != nil {
				names[c.PolicyID] = p.Name
				var own []proto.ComplianceCheck
				_ = json.Unmarshal(p.Checks, &own)
				for _, check := range own {
					byID[check.ID] = check
				}
			}
			checks[c.PolicyID] = byID
		}
		check, ok := checks[c.PolicyID][c.CheckID]
		out.Corrections = append(out.Corrections, correctionView{ComplianceCorrection: c,
			PolicyName: names[c.PolicyID], Applied: ok && correctionApplies(c, check)})
	}
	writeJSONResponse(w, out)
}

// benchmarkOwnCheck finds a check as the benchmark has it, uncorrected. The
// benchmark is nil when it, or the check in it, does not exist.
func (s *Server) benchmarkOwnCheck(ctx context.Context, policyID, checkID string) (*store.CompliancePolicy, proto.ComplianceCheck, error) {
	p, err := s.store.GetCompliancePolicy(ctx, policyID)
	if err != nil || p == nil {
		return nil, proto.ComplianceCheck{}, err
	}
	var checks []proto.ComplianceCheck
	if err := json.Unmarshal(p.Checks, &checks); err != nil {
		return nil, proto.ComplianceCheck{}, err
	}
	for _, c := range checks {
		if c.ID == checkID {
			return p, c, nil
		}
	}
	return nil, proto.ComplianceCheck{}, nil
}

// benchmarkCheckResponse is one check of a benchmark as published, with its
// correction when there is one.
type benchmarkCheckResponse struct {
	PolicyID   string `json:"policy_id"`
	PolicyName string `json:"policy_name"`
	OS         string `json:"os"`
	// Check is the benchmark's own, before any correction.
	Check proto.ComplianceCheck `json:"check"`
	// Unsupported are the benchmark's own rules the endpoint engine cannot
	// read.
	Unsupported []unsupportedRule `json:"unsupported"`
	Correction  *correctionView   `json:"correction"`
}

// GET /api/compliance/policies/{id}/checks/{check}
func (s *Server) handleGetBenchmarkCheck(w http.ResponseWriter, r *http.Request) {
	p, check, err := s.benchmarkOwnCheck(r.Context(), r.PathValue("id"), r.PathValue("check"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if p == nil {
		http.Error(w, "no such check in that benchmark", http.StatusNotFound)
		return
	}
	corrections, err := s.store.ListComplianceCorrections(r.Context(), p.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	check.Condition = checkCondition(check.Condition)
	out := benchmarkCheckResponse{PolicyID: p.ID, PolicyName: p.Name, OS: p.OS, Check: check,
		Unsupported: unreadableRules(check.Rules, p.OS)}
	for _, c := range corrections {
		if c.CheckID == check.ID {
			out.Correction = &correctionView{ComplianceCorrection: c, PolicyName: p.Name, Applied: correctionApplies(c, check)}
		}
	}
	writeJSONResponse(w, out)
}

// unreadableRules lists the rules the endpoint engine cannot evaluate.
func unreadableRules(rules []string, platform string) []unsupportedRule {
	out := []unsupportedRule{}
	for _, rule := range rules {
		if why := scarules.Unsupported(rule, platform); why != "" {
			out = append(out, unsupportedRule{Rule: rule, Reason: why})
		}
	}
	return out
}

// saveComplianceCorrectionRequest is the body of PUT
// /api/compliance/policies/{id}/checks/{check}/correction.
type saveComplianceCorrectionRequest struct {
	// Condition is all (the default), any or none.
	Condition string   `json:"condition"`
	Rules     []string `json:"rules" api:"required"`
	Reason    string   `json:"reason" api:"required"`
}

// mayAuthorRules reports whether the caller may write rules that run
// wherever a benchmark is scanned. That is every endpoint it was written
// for, on a schedule too, so it takes management rights over all of them.
func (s *Server) mayAuthorRules(w http.ResponseWriter, r *http.Request) bool {
	scope, err := s.endpointScope(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return false
	}
	if scope != nil {
		http.Error(w, "a benchmark's rules run on every endpoint it is scanned on, and your management rights cover only some", http.StatusForbidden)
		return false
	}
	return true
}

// correctedRules checks the rules of a correction and trims them.
func correctedRules(rules []string, platform string) ([]string, error) {
	var out []string
	for _, rule := range rules {
		rule = strings.TrimSpace(rule)
		if rule == "" {
			continue
		}
		if len(rule) > maxCorrectionRuleLen {
			return nil, fmt.Errorf("a rule is longer than %d characters", maxCorrectionRuleLen)
		}
		if strings.ContainsAny(rule, "\r\n\x00") {
			return nil, fmt.Errorf("a rule is one line")
		}
		if why := scarules.Unsupported(rule, platform); why != "" {
			return nil, fmt.Errorf("endpoints cannot evaluate %q: %s", rule, why)
		}
		out = append(out, rule)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one rule is required")
	}
	if len(out) > maxCorrectionRules {
		return nil, fmt.Errorf("a check can have at most %d rules", maxCorrectionRules)
	}
	return out, nil
}

// PUT /api/compliance/policies/{id}/checks/{check}/correction
func (s *Server) handleSaveComplianceCorrection(w http.ResponseWriter, r *http.Request) {
	if !s.mayAuthorRules(w, r) {
		return
	}
	var body saveComplianceCorrectionRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<19)).Decode(&body); err != nil {
		http.Error(w, "invalid JSON", http.StatusBadRequest)
		return
	}
	body.Reason = strings.TrimSpace(body.Reason)
	if body.Reason == "" || utf8.RuneCountInString(body.Reason) > 2000 {
		http.Error(w, "reason is required: what is wrong with the benchmark's own rule", http.StatusBadRequest)
		return
	}
	condition := strings.ToLower(strings.TrimSpace(body.Condition))
	if condition != "" && condition != "all" && condition != "any" && condition != "none" {
		http.Error(w, "condition must be all, any or none", http.StatusBadRequest)
		return
	}
	condition = checkCondition(condition)
	p, check, err := s.benchmarkOwnCheck(r.Context(), r.PathValue("id"), r.PathValue("check"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if p == nil {
		http.Error(w, "no such check in that benchmark", http.StatusNotFound)
		return
	}
	rules, err := correctedRules(body.Rules, p.OS)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if condition == checkCondition(check.Condition) && slices.Equal(rules, check.Rules) {
		http.Error(w, "these are the benchmark's own rules", http.StatusBadRequest)
		return
	}
	original := check.Rules
	if original == nil {
		original = []string{}
	}
	saved, err := s.store.SaveComplianceCorrection(r.Context(), store.ComplianceCorrection{
		PolicyID: p.ID, CheckID: check.ID, Title: check.Title, Condition: condition, Rules: rules,
		OriginalCondition: checkCondition(check.Condition), OriginalRules: original,
		Reason: body.Reason, CreatedBy: auth.CurrentUser(r.Context()).Username,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "compliance.correction.save", Actor: saved.CreatedBy, Target: check.Title, Severity: "notice",
		Detail: map[string]any{"policy": p.Name, "check_id": check.ID, "condition": condition, "rules": rules,
			"original_condition": saved.OriginalCondition, "original_rules": original, "reason": body.Reason}})
	writeJSONResponse(w, correctionView{ComplianceCorrection: saved, PolicyName: p.Name, Applied: true})
}

// DELETE /api/compliance/policies/{id}/checks/{check}/correction
func (s *Server) handleDeleteComplianceCorrection(w http.ResponseWriter, r *http.Request) {
	if !s.mayAuthorRules(w, r) {
		return
	}
	c, err := s.store.DeleteComplianceCorrection(r.Context(), r.PathValue("id"), r.PathValue("check"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if c == nil {
		http.Error(w, "no such correction", http.StatusNotFound)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "compliance.correction.delete", Actor: auth.CurrentUser(r.Context()).Username,
		Target: c.Title, Severity: "notice", Detail: map[string]any{"policy_id": c.PolicyID, "check_id": c.CheckID, "rules": c.Rules, "reason": c.Reason}})
	w.WriteHeader(http.StatusNoContent)
}
