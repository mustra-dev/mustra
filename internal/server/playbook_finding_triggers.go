package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A playbook trigger that runs its playbook on the endpoint a detection
// finding is about: "a YARA rule matched, so isolate that machine".
//
// It is the only unattended way to quarantine, so it is bounded on every
// side. It acts on the one endpoint the finding names and only if the
// playbook targets it anyway; both authors must still hold the permissions
// and management rights, and an approval policy still parks the run for
// somebody else; one finding is acted on once; and a trigger that reaches
// its hourly number of endpoints turns itself off, because a rule that
// suddenly matches everywhere is more likely wrong than right.

const (
	findingTriggerActor    = "trigger:" + store.TriggerFinding
	findingDefaultCooldown = 3600
	findingDefaultHourly   = 5
	findingMaxHourly       = 100
	// findingRunWait is how long a finding waits for a fleet-wide run of
	// the same playbook, which may be on the same endpoint, to finish.
	findingRunWait = 10 * time.Minute
)

var findingKinds = []string{"signal", "indicator", "yara", "sigma"}

// detectionFinding is a new finding on one endpoint.
type detectionFinding struct {
	Kind     string // one of findingKinds
	RuleID   string
	Name     string // the signal's, indicator's or rule's
	Severity string
	AgentID  string
	// Value tells two findings of one rule on one endpoint apart.
	Value string
	// At is when it happened on the endpoint; zero means now.
	At time.Time
}

func (f detectionFinding) key() string {
	sum := sha256.Sum256([]byte(f.Kind + "\x00" + f.RuleID + "\x00" + f.Value))
	return hex.EncodeToString(sum[:])
}

func (f detectionFinding) severity() string {
	if f.Severity == "critical" || f.Severity == "info" {
		return f.Severity
	}
	return "warning"
}

// findingRaised hands a new finding to the triggers, without holding up
// whoever recorded it.
func (s *Server) findingRaised(ctx context.Context, f detectionFinding) {
	// An endpoint's clock may be ahead; one that is behind, or an outbox
	// draining after a week offline, reports what happened before now.
	if now := time.Now(); f.At.IsZero() || f.At.After(now) {
		f.At = now
	}
	go s.fireFindingTriggers(context.WithoutCancel(ctx), f)
}

func (s *Server) fireFindingTriggers(ctx context.Context, f detectionFinding) {
	if f.AgentID == "" {
		return
	}
	triggers, err := s.store.ListPlaybookTriggers(ctx)
	if err != nil {
		s.logger.Warn("could not read playbook triggers", "error", err)
		return
	}
	for _, t := range triggers {
		if t.Kind == store.TriggerFinding && t.Enabled && findingMatches(t, f) {
			s.startFindingPlaybook(ctx, t, f)
		}
	}
}

func findingMatches(t store.PlaybookTrigger, f detectionFinding) bool {
	return slices.Contains(t.FindingKinds, f.Kind) &&
		(t.Severity == "" || t.Severity == f.severity()) &&
		(t.TitleMatch == "" || strings.Contains(strings.ToLower(f.Name), strings.ToLower(t.TitleMatch)))
}

// startFindingPlaybook runs one trigger for one finding, or records why it
// did not.
func (s *Server) startFindingPlaybook(ctx context.Context, t store.PlaybookTrigger, f detectionFinding) {
	host := s.hostnameFor(ctx, f.AgentID)
	what := safeTruncate(fmt.Sprintf("%s %q on %s", f.Kind, f.Name, host), 300)
	record := func(action, severity, outcome, playbook string, detail map[string]any) {
		d := map[string]any{"trigger_id": t.ID, "playbook_id": t.PlaybookID, "finding": what, "rule_id": f.RuleID, "author": t.CreatedBy}
		for k, v := range detail {
			d[k] = v
		}
		s.audit(ctx, auditEvent{Action: action, Actor: findingTriggerActor, Target: playbook, AgentID: f.AgentID,
			Severity: severity, Outcome: outcome, Detail: d})
	}
	pb, err := s.store.GetPlaybook(ctx, t.PlaybookID)
	if err != nil || pb == nil {
		s.logger.Warn("finding trigger points at a playbook that is gone", "trigger", t.ID, "error", err)
		return
	}
	refuse := func(reason string) {
		s.logger.Warn("finding trigger did not start its playbook", "playbook", pb.Name, "host", host, "reason", reason)
		record("playbook.trigger_refused", "warning", "denied", pb.Name, map[string]any{"reason": reason})
	}
	if !pb.Enabled {
		refuse("the playbook is disabled")
		return
	}
	var steps []playbookStep
	if err := json.Unmarshal(pb.Steps, &steps); err != nil {
		refuse("the playbook has no usable steps")
		return
	}
	authors := []string{t.CreatedBy, playbookAuthor(*pb)}
	if err := s.findingAuthority(ctx, authors, steps, f.AgentID); err != nil {
		refuse(err.Error())
		return
	}
	targets, skipped, err := s.namedPlaybookTargets(ctx, *pb, []string{f.AgentID})
	if err != nil {
		refuse(err.Error())
		return
	}
	if len(targets) != 1 {
		refuse(strings.Join(skipped, "; "))
		return
	}

	run := store.FindingRun{ID: idgen.New("pbf-"), TriggerID: t.ID, PlaybookID: pb.ID, AgentID: f.AgentID,
		Key: f.key(), Finding: what, SeenAt: f.At, Authors: authors}
	outcome, first, err := s.store.ClaimFindingTrigger(ctx, run)
	if err != nil {
		refuse(err.Error())
		return
	}
	switch outcome {
	case store.FindingCooldown:
		// Once per cooldown: a rule matching a thousand files must not
		// write a thousand audit rows to say nothing happened.
		if first {
			record("playbook.trigger_held", "notice", "", pb.Name, map[string]any{"cooldown_seconds": t.MinIntervalSeconds})
		}
		return
	case store.FindingLimit:
		record("playbook.trigger_stopped", "warning", "", pb.Name, map[string]any{"max_endpoints_per_hour": t.MaxEndpointsPerHour})
		s.notify(ctx, "critical", playbooksSource, "A trigger stopped itself: "+pb.Name,
			fmt.Sprintf("It reached its limit of %d endpoint(s) in an hour and is off. The finding that stopped it: %s.", t.MaxEndpointsPerHour, what), "/playbooks#triggers")
		return
	case store.FindingClaimed:
	default:
		return
	}

	policy, err := s.findingApprovalPolicy(ctx, steps, f.AgentID)
	if err != nil {
		refuse(err.Error())
		return
	}
	if policy != nil {
		// Parked as the trigger's author asking to run it by hand on this
		// endpoint, so the decision, its expiry, the ban on approving your
		// own request and the checks at replay are the existing ones.
		pctx, ok := s.endpointActionPrincipal(ctx, t.CreatedBy)
		if !ok {
			refuse("the trigger's author no longer exists or is inactive")
			return
		}
		raw, _ := json.Marshal(runPlaybookRequest{AgentIDs: []string{f.AgentID}})
		req, err := s.parkOperation(pctx, policy, policy.Module, "playbooks.run",
			fmt.Sprintf("run playbook %s on %s, started by a finding (%s)", pb.Name, host, what),
			http.MethodPost, "/api/playbooks/"+pb.ID+"/run", map[string]string{"id": pb.ID}, []string{f.AgentID}, raw)
		if err != nil {
			refuse(err.Error())
			return
		}
		record("playbook.triggered", "notice", "", pb.Name, map[string]any{"approval_id": req.ID, "policy": policy.Name})
		return
	}

	waited := false
	for deadline := time.Now().Add(findingRunWait); s.runs.running("playbook:" + pb.ID); waited = true {
		if time.Now().After(deadline) {
			refuse("the playbook was still running on other endpoints")
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
	if waited {
		// Somebody may have turned the trigger off, or changed what it runs,
		// because of the very run this one waited for.
		nt, terr := s.store.GetPlaybookTrigger(ctx, t.ID)
		npb, perr := s.store.GetPlaybook(ctx, pb.ID)
		if terr != nil || perr != nil || nt == nil || npb == nil || !nt.Enabled || !npb.Enabled ||
			nt.PlaybookID != t.PlaybookID || nt.CreatedBy != t.CreatedBy || !bytes.Equal(npb.Steps, pb.Steps) {
			refuse("the trigger or the playbook was changed or turned off while it waited")
			return
		}
		if err := s.findingAuthority(ctx, authors, steps, f.AgentID); err != nil {
			refuse(err.Error())
			return
		}
	}
	// Claimed per endpoint, not per playbook: isolating a second machine
	// must not wait for the first one's steps to finish.
	runID, _, err := s.launchPlaybookClaiming(ctx, *pb, findingTriggerActor, map[string]bool{f.AgentID: true},
		playbookEndpointClaim(pb.ID, f.AgentID))
	if err != nil {
		refuse(err.Error())
		return
	}
	if err := s.store.SetFindingRun(ctx, run.ID, runID); err != nil {
		s.logger.Warn("record finding run", "run_id", runID, "error", err)
	}
	record("playbook.triggered", "warning", "", pb.Name, map[string]any{"run_id": runID, "endpoints": 1})
	s.notify(ctx, "warning", playbooksSource, "A finding started "+pb.Name, "Running on "+host+" because of "+what+".", "/playbooks#runs")
}

// findingAuthority says whether everybody a finding run acts as may still
// run these steps on this endpoint by hand.
func (s *Server) findingAuthority(ctx context.Context, authors []string, steps []playbookStep, agentID string) error {
	perms, modules := []string{auth.PermDeployManage}, []string{"playbooks"}
	if playbookStepsQuarantine(steps) {
		perms, modules = append(perms, auth.PermThreatsQuarantine), append(modules, "shell")
	}
	for _, who := range authors {
		pctx, ok := s.endpointActionPrincipal(ctx, who)
		if !ok {
			return fmt.Errorf("it acts as %q, who no longer exists or is inactive; save it again under an active account", who)
		}
		for _, p := range perms {
			if can, err := s.auth.HasPermission(pctx, auth.CurrentUser(pctx), p); err != nil {
				return err
			} else if !can {
				return fmt.Errorf("it acts as %q, who does not have the %s permission", who, p)
			}
		}
		if err := s.playbookContent(pctx, steps); err != nil {
			return fmt.Errorf("it acts as %q: %w", who, err)
		}
		for _, m := range modules {
			kept, _, err := s.narrowTargets(pctx, m, []string{agentID})
			if err != nil {
				return err
			}
			if len(kept) == 0 {
				return fmt.Errorf("the endpoint is outside the management rights of %q or the %s action group", who, m)
			}
		}
	}
	return nil
}

// findingApprovalPolicy is the policy that covers the run: the playbooks
// one, or for a playbook that isolates, the one that covers isolating by
// hand.
func (s *Server) findingApprovalPolicy(ctx context.Context, steps []playbookStep, agentID string) (*store.ApprovalPolicy, error) {
	p, err := s.matchApprovalPolicy(ctx, "playbooks", []string{agentID})
	if err != nil || p != nil || !playbookStepsQuarantine(steps) {
		return p, err
	}
	return s.matchApprovalPolicy(ctx, "shell", []string{agentID})
}

// checkFindingPause applies separation of duties to an approval step in a
// run a finding started: nobody pressed Run, so the people it acts as are
// the ones who may not wave it through. An approval also needs them to
// still hold what the rest of the run needs.
func (s *Server) checkFindingPause(ctx context.Context, pause store.PlaybookPause, who string, approve bool) error {
	if pause.RequestedBy != findingTriggerActor {
		return nil
	}
	authors, found, err := s.store.FindingRunAuthors(ctx, pause.RunID)
	if err != nil {
		return err
	}
	if !found {
		return httpError{http.StatusConflict, "it is not recorded whose trigger started this run, so it cannot be decided"}
	}
	own := slices.Contains(authors, who)
	if principal, _, ok := accessPrincipal(ctx); ok && !own {
		// The person behind an API token, whose name is not the token's.
		for _, name := range authors {
			u, err := s.store.GetUserByUsername(ctx, name)
			if err != nil {
				return err
			}
			own = own || u != nil && u.ID == principal
		}
	}
	if own {
		return httpError{http.StatusForbidden, "this run acts as you (you saved its trigger or its playbook), so somebody else has to decide it"}
	}
	if !approve {
		return nil
	}
	run, err := s.store.GetPlaybookRun(ctx, pause.RunID)
	if err != nil {
		return err
	}
	var steps []playbookStep
	if run == nil || json.Unmarshal(run.Steps, &steps) != nil {
		return httpError{http.StatusConflict, "the run's steps can no longer be read"}
	}
	for _, id := range pause.AgentIDs {
		if err := s.findingAuthority(ctx, authors, steps, id); err != nil {
			return httpError{http.StatusConflict, err.Error()}
		}
	}
	return nil
}

// checkFindingTrigger validates the fields only a finding trigger has.
func checkFindingTrigger(t *store.PlaybookTrigger) error {
	bad := func(msg string) error { return httpError{http.StatusBadRequest, msg} }
	t.FindingKinds, t.Source, t.TitleMatch = cleanIDs(t.FindingKinds), "", strings.TrimSpace(t.TitleMatch)
	if len(t.FindingKinds) == 0 {
		return bad("choose which findings start it: finding_kinds is any of " + strings.Join(findingKinds, ", "))
	}
	for _, k := range t.FindingKinds {
		if !slices.Contains(findingKinds, k) {
			return bad(fmt.Sprintf("no kind of finding is called %q; use %s", k, strings.Join(findingKinds, ", ")))
		}
	}
	if !slices.Contains([]string{"", "critical", "warning", "info"}, t.Severity) {
		return bad("a finding's severity is critical, warning or info")
	}
	if t.MaxEndpointsPerHour == 0 {
		t.MaxEndpointsPerHour = findingDefaultHourly
	}
	if t.MaxEndpointsPerHour < 1 || t.MaxEndpointsPerHour > findingMaxHourly {
		return bad(fmt.Sprintf("max_endpoints_per_hour is 1 to %d", findingMaxHourly))
	}
	if t.MinIntervalSeconds == 0 {
		t.MinIntervalSeconds = findingDefaultCooldown
	}
	return nil
}

// guidePlaybookTriggers keeps a trigger that turned itself off in the Guide
// until somebody turns it back on or deletes it: until then, findings start
// nothing.
func (s *Server) guidePlaybookTriggers(ctx context.Context) ([]guideItem, error) {
	triggers, err := s.store.ListPlaybookTriggers(ctx)
	if err != nil {
		return nil, err
	}
	var out []guideItem
	for _, t := range triggers {
		if t.StoppedAt == nil || t.Enabled {
			continue
		}
		out = append(out, guideItem{key: "trigger:" + t.ID, kind: "guidance", severity: "high",
			title:  "The finding trigger for " + t.PlaybookName + " stopped itself",
			detail: "It is off since " + t.StoppedAt.UTC().Format("2006-01-02 15:04 UTC") + ": " + t.StoppedReason + ". Check whether the rule is right before turning it back on; findings start nothing until then.",
			link:   "/playbooks#triggers"})
	}
	return out, nil
}
