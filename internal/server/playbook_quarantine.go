package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A playbook step that quarantines (or releases) each endpoint the run
// reaches, so an incident runbook can be "collect, notify the user,
// isolate" in one click.
//
// Isolation is the one step a playbook may never take unattended. A
// schedule or a trigger runs a playbook on its whole target set, and Guide
// items carry no endpoint, so "quarantine when a finding is raised" would
// isolate every endpoint the playbook targets, not the one with the
// finding: on the worst day, the fleet. A person runs it, on targets they
// can see, holding threats.quarantine.

// defaultQuarantineStepTimeout is how long a step waits for the endpoint
// to report the outcome. The agent verifies it can still reach the broker
// before keeping the rules, which takes well under a minute; a firewall
// command that hangs is the agent's to time out.
const defaultQuarantineStepTimeout = 5 * time.Minute

// playbookStepsQuarantine reports whether any step isolates or releases.
func playbookStepsQuarantine(steps []playbookStep) bool {
	for _, st := range steps {
		if st.Kind == "quarantine" {
			return true
		}
	}
	return false
}

// unattendedPlaybookAllowed refuses a playbook with a quarantine step to
// a schedule or a trigger, at save time and again when one fires (the
// step may have been added after the trigger was).
func unattendedPlaybookAllowed(pb store.Playbook) error {
	var steps []playbookStep
	if err := json.Unmarshal(pb.Steps, &steps); err != nil {
		return nil
	}
	if playbookStepsQuarantine(steps) {
		return fmt.Errorf("%q quarantines endpoints, so it only runs when a person starts it: remove its schedule and triggers, or the quarantine step", pb.Name)
	}
	return nil
}

// validateQuarantineStep checks a quarantine step as it is saved. Saving
// one needs threats.quarantine as well as deploy.manage: otherwise a
// playbook author could isolate endpoints they could not isolate by hand.
func (s *Server) validateQuarantineStep(r *http.Request, st *playbookStep, label string) error {
	if can, err := s.auth.HasPermission(r.Context(), auth.CurrentUser(r.Context()), auth.PermThreatsQuarantine); err != nil || !can {
		return fmt.Errorf("%s: a quarantine step needs the threats.quarantine permission", label)
	}
	switch st.Operation {
	case "":
		st.Operation = "quarantine"
	case "quarantine", "release":
	default:
		return fmt.Errorf("%s: operation must be quarantine or release", label)
	}
	st.QuarantineReason = strings.TrimSpace(st.QuarantineReason)
	if len(st.QuarantineReason) > quarantineMaxReason-200 {
		return fmt.Errorf("%s: the reason is longer than %d characters", label, quarantineMaxReason-200)
	}
	return nil
}

// stepQuarantine changes one endpoint and waits for the outcome, which
// the agent reports after checking it can still reach the control plane.
func (s *Server) stepQuarantine(ctx context.Context, runID string, step playbookStep,
	target store.AgentRecord, who string) (string, string) {

	apply := step.Operation != "release"
	reason := "Playbook"
	if step.Name != "" {
		reason += " step " + strconv.Quote(step.Name)
	}
	if step.QuarantineReason != "" {
		reason += ": " + step.QuarantineReason
	}
	if cur, err := s.store.GetEndpointQuarantine(ctx, target.AgentID); err == nil && cur != nil {
		// Already where the step would put it: nothing to do, and not a
		// failure that should halt the rest of the runbook.
		if apply && cur.State == store.QuarantineQuarantined {
			return "succeeded", "already quarantined"
		}
		if !apply && cur.State == store.QuarantineReleased {
			return "succeeded", "not quarantined"
		}
	} else if !apply && err == nil {
		return "succeeded", "not quarantined"
	}
	res := s.startQuarantineChange(ctx, who, target.AgentID, quarantineOp{apply: apply, reason: reason, via: "playbook"}, runID)
	if res.Status == http.StatusUnprocessableEntity {
		return "skipped", res.Error
	}
	if res.Status != http.StatusAccepted {
		return "failed", res.Error
	}
	deadline := time.Now().Add(step.timeout(defaultQuarantineStepTimeout))
	for {
		select {
		case <-ctx.Done():
			return "failed", "the server stopped waiting"
		case <-time.After(3 * time.Second):
		}
		cur, err := s.store.GetEndpointQuarantine(ctx, target.AgentID)
		if err == nil && cur != nil {
			switch cur.State {
			case store.QuarantineQuarantined:
				if apply {
					return "succeeded", "quarantined"
				}
			case store.QuarantineReleased:
				if !apply {
					return "succeeded", "released"
				}
			case store.QuarantineQuarantining, store.QuarantineReleasing:
			default:
				return "failed", firstNonEmptyString(cur.Detail, cur.State)
			}
		}
		if time.Now().After(deadline) {
			return "failed", "the endpoint had not reported the outcome after " + step.timeout(defaultQuarantineStepTimeout).String()
		}
	}
}

// requireQuarantineToRun: running a playbook that isolates endpoints needs
// threats.quarantine, as isolating them by hand does.
func (s *Server) requireQuarantineToRun(r *http.Request, pb store.Playbook) error {
	var steps []playbookStep
	if err := json.Unmarshal(pb.Steps, &steps); err != nil || !playbookStepsQuarantine(steps) {
		return nil
	}
	if can, err := s.auth.HasPermission(r.Context(), auth.CurrentUser(r.Context()), auth.PermThreatsQuarantine); err != nil || !can {
		return fmt.Errorf("this playbook quarantines endpoints, which needs the threats.quarantine permission")
	}
	return nil
}
