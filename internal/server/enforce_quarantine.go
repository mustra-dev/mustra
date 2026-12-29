package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Quarantining an endpoint on which an Enforce policy keeps failing.
//
// Like a finding trigger (playbook_finding_triggers.go) it acts with nobody
// watching, so it is bounded the same way: off unless somebody who may
// quarantine turned it on, that person's rights checked again each time, an
// approval policy still parks it, each run of failures is acted on once,
// and a policy that reaches its hourly number of endpoints turns this off,
// because a fix failing everywhere at once is more likely a bad policy than
// a bad fleet. Releasing is always up to a person.

const enforceQuarantineActor = "enforce"

// enforceQuarantineRequest is a policy's quarantine setting as saved.
type enforceQuarantineRequest struct {
	// Enabled needs the policy in enforce mode, and whoever saves it needs
	// the threats.quarantine permission.
	Enabled bool `json:"enabled"`
	// AfterFailures is how many fixes of one setting have to fail in a row
	// on an endpoint first, 1 to 3. 0 or left out is 3.
	AfterFailures int `json:"after_failures,omitempty"`
	// MaxPerHour is how many endpoints the policy may quarantine in an
	// hour, 1 to 100; one more turns this off. 0 or left out is 5.
	MaxPerHour int `json:"max_per_hour,omitempty"`
}

// enforceQuarantineFor works out what a save stores. A request that leaves
// the setting out keeps it, but whoever saves then stands for it: what the
// policy checks, and where, decides which endpoints are isolated.
func (s *Server) enforceQuarantineFor(ctx context.Context, req *enforceQuarantineRequest, existing *store.EnforcePolicy, mode string) (store.EnforceQuarantine, error) {
	bad := func(format string, args ...any) (store.EnforceQuarantine, error) {
		return store.EnforceQuarantine{}, httpError{http.StatusBadRequest, fmt.Sprintf(format, args...)}
	}
	var q store.EnforceQuarantine
	if req == nil {
		if existing != nil {
			q = existing.Quarantine
		}
		// Going back to report mode turns it off, rather than leaving it to
		// come back on its own with the next switch to enforce.
		q.Enabled = q.Enabled && mode == "enforce"
	} else {
		q = store.EnforceQuarantine{Enabled: req.Enabled, AfterFailures: req.AfterFailures, MaxPerHour: req.MaxPerHour}
		if q.AfterFailures == 0 {
			q.AfterFailures = store.MaxRemediationAttempts
		}
		if q.MaxPerHour == 0 {
			q.MaxPerHour = store.EnforceQuarantineHourly
		}
		if q.AfterFailures < 1 || q.AfterFailures > store.MaxRemediationAttempts {
			return bad("quarantine.after_failures is 1 to %d", store.MaxRemediationAttempts)
		}
		if q.MaxPerHour < 1 || q.MaxPerHour > findingMaxHourly {
			return bad("quarantine.max_per_hour is 1 to %d", findingMaxHourly)
		}
		if q.Enabled && mode != "enforce" {
			return bad("only a policy in enforce mode can quarantine endpoints")
		}
	}
	if !q.Enabled {
		return q, nil
	}
	q.SetBy = auth.CurrentUser(ctx).Username
	can, err := s.auth.HasPermission(ctx, auth.CurrentUser(ctx), auth.PermThreatsQuarantine)
	if err != nil {
		return q, err
	}
	why := ""
	if !can {
		why = "you do not have the " + auth.PermThreatsQuarantine + " permission"
	} else if why, err = s.enforceQuarantineActor(ctx, q.SetBy); err != nil {
		return q, err
	}
	if why != "" {
		return q, httpError{http.StatusForbidden, "this policy quarantines endpoints as whoever saved it last, and " + why + "; turn its quarantine off to save it"}
	}
	return q, nil
}

// enforceQuarantineActor says why username may not have endpoints
// quarantined on their behalf, or "" when they may.
func (s *Server) enforceQuarantineActor(ctx context.Context, username string) (string, error) {
	pctx, ok := s.endpointActionPrincipal(ctx, username)
	if !ok {
		return fmt.Sprintf("%q is not an active account", username), nil
	}
	for _, p := range []string{auth.PermDeployManage, auth.PermThreatsQuarantine} {
		if can, err := s.auth.HasPermission(pctx, auth.CurrentUser(pctx), p); err != nil {
			return "", err
		} else if !can {
			return fmt.Sprintf("%q does not have the %s permission", username, p), nil
		}
	}
	return "", nil
}

// enforceFailure picks the result a policy may quarantine an endpoint for:
// a setting known to be wrong now, whose fix failed often enough in a row.
// Not one whose re-check could not tell, and never "unknown".
func enforceFailure(p store.EnforcePolicy, rows []store.EnforceResult, unverified map[string]bool) *store.EnforceResult {
	if p.Mode != "enforce" || !p.Quarantine.Enabled || p.Quarantine.AfterFailures < 1 {
		return nil
	}
	for i, r := range rows {
		if (r.State == "failed" || r.State == "failing") && !unverified[r.SettingID] && r.ConsecutiveFailures >= p.Quarantine.AfterFailures {
			return &rows[i]
		}
	}
	return nil
}

// respondToEnforce acts on one endpoint's results of one pass.
func (s *Server) respondToEnforce(ctx context.Context, p store.EnforcePolicy, target store.AgentRecord, rows []store.EnforceResult, unverified map[string]bool) {
	holds := p.Mode == "enforce" && len(rows) > 0
	for _, r := range rows {
		holds = holds && (r.State == "compliant" || r.State == "remediated")
	}
	if holds {
		if err := s.store.ClearEnforceQuarantine(ctx, p.ID, target.AgentID); err != nil {
			s.logger.Warn("enforce: could not clear a past quarantine", "policy", p.Name, "error", err)
		}
		return
	}
	if row := enforceFailure(p, rows, unverified); row != nil {
		s.enforceQuarantine(ctx, p, target, *row)
	}
}

func (s *Server) enforceQuarantine(ctx context.Context, p store.EnforcePolicy, target store.AgentRecord, row store.EnforceResult) {
	link := "/enforce#" + p.ID
	record := func(action, severity, outcome string, detail map[string]any) {
		d := map[string]any{"policy_id": p.ID, "setting": row.Name, "consecutive_failures": row.ConsecutiveFailures, "set_by": p.Quarantine.SetBy, "endpoint": target.Hostname}
		for k, v := range detail {
			d[k] = v
		}
		s.audit(ctx, auditEvent{Action: action, Actor: enforceQuarantineActor, Target: p.Name, AgentID: target.AgentID,
			Severity: severity, Outcome: outcome, Detail: d})
	}
	stopped := func(reason string) {
		record("enforce.quarantine_stopped", "warning", "", map[string]any{"reason": reason})
		s.notify(ctx, "critical", "Enforce", p.Name+" no longer quarantines endpoints", "It turned that off itself: "+reason+".", link)
	}
	fail := func(err error) {
		s.logger.Warn("enforce: could not quarantine", "policy", p.Name, "hostname", target.Hostname, "error", err)
	}

	cur, err := s.store.GetEndpointQuarantine(ctx, target.AgentID)
	if err != nil {
		fail(err)
		return
	}
	if cur != nil && cur.State != store.QuarantineReleased && cur.State != store.QuarantineFailed && cur.State != store.QuarantineUnsupported {
		return // isolated already, or changing
	}
	who := p.Quarantine.SetBy
	why, err := s.enforceQuarantineActor(ctx, who)
	if err != nil {
		fail(err)
		return
	}
	if why != "" {
		reason := "it acts as whoever saved the policy, and " + why
		if ok, err := s.store.StopEnforceQuarantine(ctx, p.ID, who, reason); err != nil {
			fail(err)
		} else if ok {
			stopped(reason)
		}
		return
	}
	outcome, err := s.store.ClaimEnforceQuarantine(ctx, idgen.New("enq-"), p, target.AgentID, row.Name)
	if err != nil {
		fail(err)
		return
	}
	switch outcome {
	case store.EnforceQuarantineClaimed:
	case store.EnforceQuarantineLimit:
		stopped(fmt.Sprintf("%d endpoint(s) in an hour is its limit, and %s failed too", p.Quarantine.MaxPerHour, target.Hostname))
		return
	default:
		return
	}

	// From here on this run of failures is spent, whatever comes of it, so
	// each refusal is told once and not every half hour.
	refuse := func(reason string) {
		record("enforce.quarantine_refused", "warning", "denied", map[string]any{"reason": reason})
		s.notify(ctx, "warning", "Enforce", p.Name+" did not quarantine "+target.Hostname, safeTruncate(reason, 300), link)
	}
	pctx, ok := s.endpointActionPrincipal(ctx, who)
	if !ok {
		refuse(fmt.Sprintf("%q is not an active account", who))
		return
	}
	kept, _, err := s.narrowTargets(pctx, "shell", []string{target.AgentID})
	if err != nil {
		refuse(err.Error())
		return
	}
	if len(kept) == 0 {
		refuse(fmt.Sprintf("the endpoint is outside the management rights of %q or the shell action group", who))
		return
	}
	// The endpoint is what knows whether it runs the message broker, so
	// one that does not say it checks is left to a person.
	var reported proto.AgentSettings
	_ = json.Unmarshal(target.Settings, &reported)
	if !reported.ProtectsBroker {
		refuse("agent " + target.AgentVersion + " does not check whether it runs mustra's own message broker; update it, or quarantine it by hand")
		return
	}
	reason := safeTruncate(fmt.Sprintf("Enforce policy %q: %q is not in place after %d failed fix(es) in a row", p.Name, row.Name, row.ConsecutiveFailures), quarantineMaxReason)
	policy, err := s.matchApprovalPolicy(ctx, "shell", []string{target.AgentID})
	if err != nil {
		refuse(err.Error())
		return
	}
	if policy != nil {
		// Parked as that person asking to do it by hand, so the decision,
		// its expiry, the ban on approving your own request and the checks
		// at replay are the existing ones.
		raw, _ := json.Marshal(quarantineRequest{Reason: reason})
		req, err := s.parkOperation(pctx, policy, policy.Module, "POST /api/agents/{id}/quarantine",
			safeTruncate("quarantine "+target.Hostname+": "+reason, 500), http.MethodPost, "/api/agents/"+target.AgentID+"/quarantine",
			map[string]string{"id": target.AgentID}, []string{target.AgentID}, raw)
		if err != nil {
			refuse(err.Error())
			return
		}
		record("enforce.quarantine", "notice", "", map[string]any{"approval_id": req.ID, "policy": policy.Name})
		return
	}
	res := s.startQuarantineChange(pctx, who, target.AgentID, quarantineOp{apply: true, reason: reason, via: "enforce policy " + p.Name}, "")
	if res.Status != http.StatusAccepted {
		refuse(res.Error)
		return
	}
	record("enforce.quarantine", "warning", "", map[string]any{"run_id": res.RunID})
	s.notify(ctx, "critical", "Enforce", p.Name+" is quarantining "+target.Hostname, reason+". It stays isolated until somebody releases it.", "/endpoint/"+target.AgentID)
}

// guideEnforce keeps a policy whose quarantine turned itself off in the
// Guide until somebody saves that setting again: until then, failures are
// only reported.
func (s *Server) guideEnforce(ctx context.Context) ([]guideItem, error) {
	policies, err := s.store.ListEnforcePolicies(ctx)
	if err != nil {
		return nil, err
	}
	var out []guideItem
	for _, p := range policies {
		if p.Quarantine.StoppedAt == nil || p.Quarantine.Enabled {
			continue
		}
		out = append(out, guideItem{key: "quarantine:" + p.ID, kind: "guidance", severity: "high",
			title:  "The Enforce policy " + p.Name + " no longer quarantines endpoints",
			detail: "It turned that off itself at " + p.Quarantine.StoppedAt.UTC().Format("2006-01-02 15:04 UTC") + ": " + p.Quarantine.StoppedReason + ". Check whether the policy is right before turning it back on. Endpoints it isolated stay isolated until you release them.",
			link:   "/enforce#" + p.ID})
	}
	return out, nil
}
