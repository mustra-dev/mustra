package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// What stored records reach, for the routes that change one: a request names
// the record, and at most what it should reach from now on.

// storedReach lists the endpoints a stored record reaches, online or not. A
// record that does not exist reaches none; the handler answers for it.
type storedReach func(s *Server, ctx context.Context, id string) ([]string, error)

type actionResolver = func(*Server, *http.Request, []byte) (endpointAction, error)

// over is an act on the record in the path: deleting it, stopping it,
// acknowledging it. It needs management rights and no action group.
func over(param string, reach storedReach) actionResolver {
	return func(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
		id := r.PathValue(param)
		return endpointAction{Summary: r.Method + " " + r.URL.Path,
			Stored: func(ctx context.Context) ([]string, error) { return reach(s, ctx, id) }}, nil
	}
}

// edit adds what the record reaches now to a resolver that reads what it is
// to reach. The record is the path's, or the body's "id" on a route that
// creates or updates.
func edit(inner actionResolver, reach storedReach) actionResolver {
	return func(s *Server, r *http.Request, body []byte) (endpointAction, error) {
		a, err := inner(s, r, body)
		id := r.PathValue("id")
		if ids := bodyStrings(body, "id"); id == "" && len(ids) > 0 {
			id = ids[0]
		}
		if err == nil && id != "" {
			a.Stored = func(ctx context.Context) ([]string, error) { return reach(s, ctx, id) }
		}
		return a, err
	}
}

// editKeepingGroups is edit for a record whose handler keeps the groups it
// has when the body leaves group_ids out. An empty list still asks for every
// endpoint.
func editKeepingGroups(reach storedReach) actionResolver {
	return edit(func(s *Server, r *http.Request, body []byte) (endpointAction, error) {
		var req struct {
			GroupIDs []string `json:"group_ids"`
		}
		// A body that does not decode is the handler's to refuse; until then
		// it counts as the whole fleet.
		if json.Unmarshal(body, &req) == nil && req.GroupIDs == nil {
			id := r.PathValue("id")
			return endpointAction{Fleet: func(ctx context.Context) ([]string, error) { return reach(s, ctx, id) }}, nil
		}
		return bodyAgentsOrFleet(nil, []string{"group_ids"}, false)(s, r, body)
	}, reach)
}

// authorizeStored refuses a change to a record that reaches endpoints outside
// scope. An endpoint removed from the inventory is nobody's to manage and
// does not count.
func (s *Server) authorizeStored(w http.ResponseWriter, r *http.Request, a endpointAction, scope map[string]bool) bool {
	ctx := r.Context()
	reached, err := a.Stored(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return false
	}
	outside := map[string]bool{}
	for _, id := range reached {
		if !scope[id] {
			outside[id] = true
		}
	}
	if len(outside) == 0 {
		return true
	}
	known, err := s.allAgentIDs(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return false
	}
	var out []string
	for _, id := range known {
		if outside[id] {
			out = append(out, id)
		}
	}
	if len(out) == 0 {
		return true
	}
	s.audit(ctx, auditEvent{Action: firstNonEmptyString(a.Module, "endpoint") + ".denied", Actor: auth.CurrentUser(ctx).Username,
		Target: firstNonEmptyString(a.Summary, r.URL.Path), Outcome: "denied", Severity: "warning",
		Detail: map[string]any{"outside_rights": len(out), "path": r.URL.Path}})
	http.Error(w, fmt.Sprintf("%s %d endpoint(s) outside your management rights (%s)", firstNonEmptyString(a.StoredAs, "this already applies to"), len(out), s.hostnamesFor(ctx, out)), http.StatusForbidden)
	return false
}

// groupsReach is the members of groups, or every endpoint for a record that
// names none.
func (s *Server) groupsReach(ctx context.Context, groupIDs []string) ([]string, error) {
	if len(groupIDs) == 0 {
		return s.allAgentIDs(ctx)
	}
	return s.groupMembers(ctx, groupIDs)
}

func (s *Server) enforceReach(ctx context.Context, id string) ([]string, error) {
	p, err := s.store.GetEnforcePolicy(ctx, id)
	if err != nil || p == nil {
		return nil, err
	}
	agents, err := s.enforceScope(ctx, *p)
	return agentIDsOf(agents), err
}

func agentIDsOf(agents []store.AgentRecord) []string {
	ids := make([]string, 0, len(agents))
	for _, a := range agents {
		ids = append(ids, a.AgentID)
	}
	return ids
}

// resolveEnforceRollout: promoting a policy puts it to work on everything it
// targets, ring by ring, as saving it in enforce mode does at once.
func resolveEnforceRollout(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
	id := r.PathValue("id")
	return endpointAction{Summary: "roll out Enforce policy " + id,
		Fleet: func(ctx context.Context) ([]string, error) { return s.enforceReach(ctx, id) }}, nil
}

func (s *Server) storedRolloutReach(ctx context.Context, id string) ([]string, error) {
	ro, err := s.store.GetRingRollout(ctx, id)
	if err != nil || ro == nil {
		return nil, err
	}
	return s.rolloutReach(ctx, *ro)
}

// rolloutReach is a rollout's rings so far and what its later rings draw on.
func (s *Server) rolloutReach(ctx context.Context, ro store.RingRollout) ([]string, error) {
	var ids []string
	for _, ring := range ro.Rings {
		ids = append(ids, ring.AgentIDs...)
	}
	switch ro.Kind {
	case "enforce":
		reached, err := s.enforceReach(ctx, ro.SourceID)
		return append(ids, reached...), err
	case "software":
		raw, err := s.store.RingRolloutPayload(ctx, ro.ID)
		if err != nil {
			return nil, err
		}
		var p softwareRolloutPayload
		if err := json.Unmarshal(raw, &p); err != nil {
			return nil, fmt.Errorf("rollout payload: %w", err)
		}
		return append(ids, p.AgentIDs...), nil
	}
	// Patching: its author's reach within the target, as patchRolloutAgents
	// has it. With the author gone no later ring starts.
	pctx, ok, err := s.endpointActionAuthor(ctx, ro.CreatedBy)
	if err != nil || !ok {
		return ids, err
	}
	if perm, err := s.missingPermission(pctx, auth.PermPatchesManage); err != nil || perm != "" {
		return ids, err
	}
	p := patchParams(&ro)
	agents, err := s.resolvePatchTargetsWith(ctx, p.TargetOS, p.TargetSite, p.TargetAgent, p.TargetVulnID, true)
	if err != nil {
		return nil, err
	}
	kept, _, err := s.narrowTargets(pctx, "patches", agentIDsOf(filterToAgents(agents, p.TargetAgents)))
	return append(ids, kept...), err
}

func (s *Server) scheduleReach(ctx context.Context, id string) ([]string, error) {
	act, err := s.store.GetScheduledAction(ctx, id)
	if err != nil || act == nil {
		return nil, err
	}
	return s.scheduleTargetIDs(ctx, *act)
}

// scheduleTargetIDs is every endpoint a schedule names, online or not, before
// its package narrows them.
func (s *Server) scheduleTargetIDs(ctx context.Context, act store.ScheduledAction) ([]string, error) {
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return nil, err
	}
	if len(act.AgentIDs)+len(act.GroupIDs) > 0 {
		// A deleted group has no members and still counts as picked.
		picked, err := s.groupMembers(ctx, act.GroupIDs)
		if err != nil {
			return nil, err
		}
		picked = append(picked, act.AgentIDs...)
		if len(picked) == 0 {
			return nil, nil
		}
		agents = filterToAgents(agents, picked)
	}
	var ids []string
	for _, a := range agents {
		if (act.TargetOS == "" || a.OS == act.TargetOS) && (act.TargetSite == "" || a.Site == act.TargetSite) && (act.TargetAgent == "" || a.AgentID == act.TargetAgent) {
			ids = append(ids, a.AgentID)
		}
	}
	return ids, nil
}

// playbookReach is what a playbook runs on unattended. One that only people
// run is checked when somebody runs it.
func (s *Server) playbookReach(ctx context.Context, id string) ([]string, error) {
	pb, err := s.store.GetPlaybook(ctx, id)
	if err != nil || pb == nil {
		return nil, err
	}
	if pb.ScheduleKind == "" || pb.ScheduleKind == "none" {
		triggers, err := s.store.ListPlaybookTriggers(ctx)
		if err != nil {
			return nil, err
		}
		if !slices.ContainsFunc(triggers, func(t store.PlaybookTrigger) bool { return t.PlaybookID == id }) {
			return nil, nil
		}
	}
	return s.playbookReachIDs(ctx, pb.GroupID, pb.OS, pb.GroupDeleted)
}

func (s *Server) triggerReach(ctx context.Context, id string) ([]string, error) {
	t, err := s.store.GetPlaybookTrigger(ctx, id)
	if err != nil || t == nil {
		return nil, err
	}
	return s.playbookReach(ctx, t.PlaybookID)
}

// revealRuleReach is the endpoints a rule searches: its groups', or for a
// quick search, which names none when endpoints were picked, those it scanned.
func (s *Server) revealRuleReach(ctx context.Context, id string) ([]string, error) {
	rule, err := s.store.GetRevealRule(ctx, id)
	if err != nil || rule == nil {
		return nil, err
	}
	if rule.Kind != "quick" {
		return s.groupsReach(ctx, rule.GroupIDs)
	}
	scans, err := s.store.ListRevealScans(ctx, id)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, sc := range scans {
		ids = append(ids, sc.AgentID)
	}
	return ids, nil
}

func (s *Server) revealRulesReach(ctx context.Context, ruleIDs []string) ([]string, error) {
	var ids []string
	for _, id := range ruleIDs {
		reached, err := s.revealRuleReach(ctx, id)
		if err != nil {
			return nil, err
		}
		ids = append(ids, reached...)
	}
	return ids, nil
}

// revealSetReach: a set writes its groups and its switch onto its rules, so
// changing one changes what each of them searches now.
func (s *Server) revealSetReach(ctx context.Context, id string) ([]string, error) {
	set, err := s.store.GetRevealRuleSet(ctx, id)
	if err != nil || set == nil {
		return nil, err
	}
	ids, err := s.groupsReach(ctx, set.GroupIDs)
	if err != nil {
		return nil, err
	}
	reached, err := s.revealRulesReach(ctx, set.RuleIDs)
	return append(ids, reached...), err
}

// resolveRevealSetSave names the groups a set is to have, and what the rules
// it takes in and the set itself reach now.
func resolveRevealSetSave(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	a, err := bodyAgentsOrFleet(nil, []string{"group_ids"}, false)(s, r, body)
	id, ruleIDs := r.PathValue("id"), bodyStrings(body, "rule_ids")
	a.Stored = func(ctx context.Context) ([]string, error) {
		ids, err := s.revealRulesReach(ctx, ruleIDs)
		if err != nil || id == "" {
			return ids, err
		}
		reached, err := s.revealSetReach(ctx, id)
		return append(ids, reached...), err
	}
	return a, err
}

func (s *Server) patchPolicyReach(ctx context.Context, id string) ([]string, error) {
	p, err := s.store.GetPatchPolicy(ctx, id)
	if err != nil || p == nil {
		return nil, err
	}
	return s.groupsReach(ctx, p.GroupIDs)
}

func (s *Server) clientProfileReach(ctx context.Context, id string) ([]string, error) {
	p, err := s.store.GetClientProfile(ctx, id)
	if err != nil || p == nil {
		return nil, err
	}
	return s.groupsReach(ctx, p.GroupIDs)
}

func (s *Server) repoAssignmentReach(ctx context.Context, id string) ([]string, error) {
	return s.repoAssignmentsReach(ctx, func(a store.PatchListAssignment) bool { return a.ID == id })
}

// repoListReach: deleting a repository list deletes its assignments.
func (s *Server) repoListReach(ctx context.Context, id string) ([]string, error) {
	return s.repoAssignmentsReach(ctx, func(a store.PatchListAssignment) bool { return a.PatchListID == id })
}

func (s *Server) repoAssignmentsReach(ctx context.Context, which func(store.PatchListAssignment) bool) ([]string, error) {
	assignments, err := s.store.ListPatchListAssignments(ctx)
	if err != nil {
		return nil, err
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, a := range assignments {
		if !which(a) {
			continue
		}
		target := createPatchListAssignmentRequest{TargetPlatform: a.TargetPlatform, TargetSite: a.TargetSite, TargetAgent: a.TargetAgent}
		for _, ag := range agents {
			if patchListAssignmentMatches(target, ag) {
				ids = append(ids, ag.AgentID)
			}
		}
	}
	return ids, nil
}

func (s *Server) huntScheduleReach(ctx context.Context, id string) ([]string, error) {
	y, err := s.store.GetYaraSchedule(ctx, id)
	if err != nil || y == nil {
		return nil, err
	}
	return s.yaraScheduleTargets(ctx, *y)
}

// huntRuleReach: a rule that runs on endpoints by itself runs on all of
// them, as resolveRuleSave has it.
func (s *Server) huntRuleReach(ctx context.Context, id string) ([]string, error) {
	rule, err := s.store.GetDetectionRule(ctx, id)
	if err != nil || rule == nil || (!rule.ScanOnChange && !readsEndpointLogs(rule.Source)) {
		return nil, err
	}
	return s.allAgentIDs(ctx)
}

// findingReach is the endpoint a finding was made on.
func findingReach(table store.FindingTable) storedReach {
	return func(s *Server, ctx context.Context, id string) ([]string, error) {
		var key any = id
		if table == store.IntegrityChanges {
			n, err := strconv.ParseInt(id, 10, 64)
			if err != nil {
				return nil, nil // the handler refuses it
			}
			key = n
		}
		agentID, err := s.store.FindingAgentID(ctx, table, key)
		if err != nil || agentID == "" {
			return nil, err
		}
		return []string{agentID}, nil
	}
}

func (s *Server) monitorReach(ctx context.Context, id string) ([]string, error) {
	m, err := s.store.GetIntegrityMonitor(ctx, id)
	if err != nil || m == nil {
		return nil, err
	}
	return s.groupMembers(ctx, m.GroupIDs)
}

// watchlistReach is the endpoints whose monitors use a watchlist: a change to
// it is pushed to them.
func (s *Server) watchlistReach(ctx context.Context, id string) ([]string, error) {
	monitors, err := s.store.ListIntegrityMonitors(ctx)
	if err != nil {
		return nil, err
	}
	var groupIDs []string
	for _, m := range monitors {
		if m.WatchlistID == id {
			groupIDs = append(groupIDs, m.GroupIDs...)
		}
	}
	return s.groupMembers(ctx, groupIDs)
}

func (s *Server) surveyReach(ctx context.Context, id string) ([]string, error) {
	n, err := s.store.GetNetworkSurvey(ctx, id)
	if err != nil || n == nil {
		return nil, err
	}
	return n.AgentIDs, nil
}

func (s *Server) deployJobReach(ctx context.Context, id string) ([]string, error) {
	job, err := s.store.GetDeployJob(ctx, id)
	if err != nil || job == nil {
		return nil, err
	}
	return []string{job.Job.AgentID}, nil
}

// resolveMDMPIN names the Mac a command's PIN unlocks. One linked to no
// endpoint is in nobody's computer group, as for a command to it.
func resolveMDMPIN(s *Server, r *http.Request, _ []byte) (endpointAction, error) {
	ctx := r.Context()
	a := endpointAction{Summary: "read an MDM command's PIN"}
	cmd, err := s.store.GetMDMCommand(ctx, r.PathValue("id"))
	if err != nil || cmd == nil {
		return a, err
	}
	dev, err := s.store.GetMDMDevice(ctx, cmd.UDID)
	if err != nil {
		return a, err
	}
	if dev != nil && dev.AgentID != "" {
		a.Explicit = []string{dev.AgentID}
		return a, nil
	}
	scope, err := s.endpointScope(ctx)
	if err == nil && scope != nil {
		err = httpError{http.StatusForbidden, mdmUnlinkedOutOfScope}
	}
	return a, err
}

func (s *Server) exceptionReach(ctx context.Context, id string) ([]string, error) {
	exceptions, err := s.store.ListComplianceExceptions(ctx)
	if err != nil {
		return nil, err
	}
	for _, e := range exceptions {
		if e.ID == id {
			return s.groupsReach(ctx, cleanIDs([]string{e.GroupID}))
		}
	}
	return nil, nil
}

func (s *Server) windowReach(ctx context.Context, id string) ([]string, error) {
	w, err := s.store.GetMaintenanceWindow(ctx, id)
	if err != nil || w == nil {
		return nil, err
	}
	return s.groupsReach(ctx, w.GroupIDs)
}

// machineReach is the endpoint a provisioning record would reinstall: the one
// it was last armed for, and the one that reports its MAC address.
func (s *Server) machineReach(ctx context.Context, id string) ([]string, error) {
	m, err := s.store.GetProvisioningMachine(ctx, id)
	if err != nil || m == nil {
		return nil, err
	}
	owner, err := s.endpointWithMAC(ctx, m.MAC)
	return cleanIDs([]string{m.AgentID, owner}), err
}

// resolveMachineSave names the endpoint that reports the MAC address given.
// Most records are for machines that are no endpoint yet.
func resolveMachineSave(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	a := endpointAction{Summary: "save a provisioning record"}
	macs := bodyStrings(body, "mac")
	if len(macs) == 0 {
		return a, nil
	}
	mac := normalizeMAC(macs[0])
	if mac == "" {
		return a, nil // the handler refuses it
	}
	owner, err := s.endpointWithMAC(r.Context(), mac)
	a.Explicit = cleanIDs([]string{owner})
	return a, err
}
