package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Who an unattended playbook run acts as.
//
// Run now is checked against the person who presses it: their management
// rights, the playbooks action group and the approval policies. A schedule
// or a trigger has nobody pressing anything, and both used to launch with
// no check at all, so an operator limited to one group could save a
// webhook trigger, or a schedule, on a fleet-wide playbook and have it run
// everywhere. Like deploy and patch schedules (fireScheduledAction,
// narrowPatchScheduleTargets), an unattended run now acts as the people
// who set it up: each one's current management rights and the playbooks
// action group, which binds everybody, narrow what it reaches. A run whose
// author no longer exists or is inactive does not start.

// playbookAuthor is the person a playbook's own schedule acts as: whoever
// last saved it, since that save set its steps, targeting and schedule.
func playbookAuthor(pb store.Playbook) string {
	if pb.UpdatedBy != "" {
		return pb.UpdatedBy
	}
	return pb.CreatedBy
}

// playbookContent refuses the steps of a playbook that deploy a package
// outside the content sets of the person in ctx: a playbook is another way to
// deploy it.
func (s *Server) playbookContent(ctx context.Context, steps []playbookStep) error {
	for i, st := range steps {
		if st.Kind != "package" || st.PackageID == "" {
			continue
		}
		ok, err := s.contentAllowed(ctx, "packages", st.PackageID)
		if err != nil {
			return err
		}
		if !ok {
			return httpError{http.StatusForbidden, st.label(i) + ": its package is not in a content set your roles grant"}
		}
	}
	return nil
}

// unattendedPlaybookReach returns the endpoints an unattended run of pb
// may act on: its targets, narrowed in turn by each author's management
// rights and the playbooks action group. dropped counts what was taken
// away. An error means the run must not start.
func (s *Server) unattendedPlaybookReach(ctx context.Context, pb store.Playbook, authors ...string) (map[string]bool, int, error) {
	targets, err := s.playbookTargets(ctx, pb)
	if err != nil {
		return nil, 0, err
	}
	ids := make([]string, 0, len(targets))
	for _, a := range targets {
		ids = append(ids, a.AgentID)
	}
	total := len(ids)
	if total == 0 {
		return nil, 0, errPlaybookNoTargets
	}
	var steps []playbookStep
	_ = json.Unmarshal(pb.Steps, &steps) // the launch says what is wrong with them
	seen := map[string]bool{}
	for _, who := range authors {
		if seen[who] {
			continue
		}
		seen[who] = true
		pctx, ok, err := s.endpointActionAuthor(ctx, who)
		if err != nil {
			return nil, 0, err
		}
		if !ok {
			return nil, 0, fmt.Errorf("it acts as %q, who no longer exists or is inactive; save it again under an active account", who)
		}
		perms := []string{auth.PermDeployManage}
		if playbookStepsQuarantine(steps) {
			perms = append(perms, auth.PermThreatsQuarantine)
		}
		if perm, err := s.missingPermission(pctx, perms...); err != nil {
			return nil, 0, err
		} else if perm != "" {
			return nil, 0, fmt.Errorf("it acts as %q, who does not have the %s permission", who, perm)
		}
		if err := s.playbookContent(pctx, steps); err != nil {
			return nil, 0, fmt.Errorf("it acts as %q: %w", who, err)
		}
		if ids, _, err = s.narrowTargets(pctx, "playbooks", ids); err != nil {
			return nil, 0, err
		}
	}
	if len(ids) == 0 {
		return nil, total, fmt.Errorf("none of the %d endpoint(s) it targets is within its author's management rights and the playbooks action group", total)
	}
	only := make(map[string]bool, len(ids))
	for _, id := range ids {
		only[id] = true
	}
	return only, total - len(ids), nil
}

// launchUnattendedPlaybook starts pb as authors, for a schedule or a
// trigger (recorded as who). It audits a run that was refused or
// narrowed, since nobody is there to read an error.
func (s *Server) launchUnattendedPlaybook(ctx context.Context, pb store.Playbook, who string, authors ...string) (string, int, error) {
	only, dropped, err := s.unattendedPlaybookReach(ctx, pb, authors...)
	if errors.Is(err, errPlaybookNoTargets) {
		return "", 0, err // nobody was refused
	}
	if err != nil {
		s.audit(ctx, auditEvent{Action: "playbooks.denied", Actor: who, Target: pb.Name, Outcome: "denied", Severity: "warning",
			Detail: map[string]any{"playbook_id": pb.ID, "authors": authors, "reason": err.Error()}})
		return "", 0, err
	}
	if dropped > 0 {
		s.logger.Info("unattended playbook narrowed by access control", "playbook", pb.Name,
			"authors", authors, "dropped", dropped, "remaining", len(only))
		s.audit(ctx, auditEvent{Action: "playbook.narrowed", Actor: who, Target: pb.Name, Severity: "notice",
			Detail: map[string]any{"playbook_id": pb.ID, "authors": authors, "dropped": dropped, "remaining": len(only)}})
	}
	return s.launchPlaybookOn(ctx, pb, who, only)
}

// playbookReachIDs is every endpoint, online or not, that a playbook with
// this targeting reaches: what saving a schedule or a trigger on it is
// checked against.
func (s *Server) playbookReachIDs(ctx context.Context, groupID, os string, groupDeleted bool) ([]string, error) {
	if groupDeleted {
		return nil, nil
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return nil, err
	}
	var members map[string]bool
	if groupID != "" {
		if members, err = s.groupMemberIDSet(ctx, groupID); err != nil {
			return nil, err
		}
	}
	var out []string
	for _, a := range agents {
		if os != "" && a.OS != os {
			continue
		}
		if members != nil && !members[a.AgentID] {
			continue
		}
		out = append(out, a.AgentID)
	}
	return out, nil
}

// resolvePlaybookSave checks a playbook save that will run unattended: one
// with a schedule, or an existing one that triggers point at. A playbook
// only ever run by hand is checked when somebody runs it.
func resolvePlaybookSave(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	var req struct {
		ID           string  `json:"id"`
		GroupID      *string `json:"group_id"`
		OS           *string `json:"os"`
		ScheduleKind string  `json:"schedule_kind"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		return endpointAction{}, httpError{http.StatusBadRequest, "invalid request body: " + err.Error()}
	}
	unattended := req.ScheduleKind != "" && req.ScheduleKind != "none"
	id := firstNonEmptyString(r.PathValue("id"), req.ID)
	if id != "" && !unattended {
		triggers, err := s.store.ListPlaybookTriggers(r.Context())
		if err != nil {
			return endpointAction{}, err
		}
		for _, t := range triggers {
			if t.PlaybookID == id {
				unattended = true
				break
			}
		}
	}
	if !unattended {
		return endpointAction{}, nil
	}
	var stored *store.Playbook
	if id != "" {
		var err error
		if stored, err = s.store.GetPlaybook(r.Context(), id); err != nil {
			return endpointAction{}, err
		}
	}
	os, groupID := playbookTargeting(stored, req.OS, req.GroupID)
	return endpointAction{Summary: "save scheduled or triggered playbook", Fleet: func(ctx context.Context) ([]string, error) {
		return s.playbookReachIDs(ctx, groupID, os, false)
	}}, nil
}

// resolvePlaybookTriggerSave checks a trigger against the playbook it
// starts.
func resolvePlaybookTriggerSave(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	var req struct {
		PlaybookID string `json:"playbook_id"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.PlaybookID == "" {
		// The handler gives the precise refusal.
		return endpointAction{}, nil
	}
	pb, err := s.store.GetPlaybook(r.Context(), req.PlaybookID)
	if err != nil || pb == nil {
		return endpointAction{}, nil
	}
	p := *pb
	return endpointAction{Summary: "save trigger for playbook " + p.Name, Fleet: func(ctx context.Context) ([]string, error) {
		return s.playbookReachIDs(ctx, p.GroupID, p.OS, p.GroupDeleted)
	}}, nil
}
