package server

// What a device replacement does besides installing software, each part only
// when asked for: carry the old endpoint's manual group memberships, owner
// and location, and approved Self Service requests over to the new one, and
// retire the old endpoint or set its lifecycle state once the job completed.
//
// Carrying over happens as the job starts, with the caller's rights. What
// happens to the old endpoint waits for the outcome, possibly for hours, so
// the requester's rights are checked again then.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

const (
	replDone    = "done"
	replKept    = "kept"
	replNothing = "nothing"
)

// lifecycleStateAttribute is the attribute old_lifecycle_state sets.
const lifecycleStateAttribute = "lifecycle_state"

// carriedAttributes describe who has a machine and where. The other
// lifecycle attributes (purchase date, warranty, cost, state) describe the
// machine itself and would be wrong on its successor.
var carriedAttributes = []string{"owner", "location"}

// replacementCarryTimeout is how long carrying over may take before a job
// whose server died in the middle stops waiting for it.
const replacementCarryTimeout = 10 * time.Minute

type replResult = store.DeviceReplacementOptionResult

func replacementCarries(o store.DeviceReplacementOptions) []replResult {
	var out []replResult
	for _, c := range []struct {
		on   bool
		kind string
	}{{o.CarryGroups, "group"}, {o.CarryAttributes, "attribute"}, {o.CarryRequests, "request"}} {
		if c.on {
			out = append(out, replResult{Kind: c.kind, Status: replPending})
		}
	}
	return out
}

func replacementTouchesOld(o store.DeviceReplacementOptions) bool {
	return o.RetireOld || o.OldLifecycleState != ""
}

// checkReplacementOptions refuses options the caller may not use: they read
// from or write to the old endpoint, which software alone does not, so it has
// to be within the caller's management rights too, and groups and attributes
// need the permission that editing them by hand does.
func (s *Server) checkReplacementOptions(ctx context.Context, o store.DeviceReplacementOptions, oldA store.AgentRecord) error {
	if o == (store.DeviceReplacementOptions{}) {
		return nil
	}
	scope, err := s.endpointScope(ctx)
	if err != nil {
		return err
	}
	if scope != nil && !scope[oldA.AgentID] {
		return httpError{http.StatusForbidden, oldA.Hostname + " is outside your management rights, so nothing but its software can be carried over and it cannot be retired"}
	}
	if o.CarryGroups || o.CarryAttributes || o.OldLifecycleState != "" {
		if may, err := s.auth.HasPermission(ctx, auth.CurrentUser(ctx), auth.PermGroupsManage); err != nil {
			return err
		} else if !may {
			return httpError{http.StatusForbidden, "carrying over groups or attributes, or setting a lifecycle state, needs the " + auth.PermGroupsManage + " permission"}
		}
	}
	if o.OldLifecycleState != "" {
		if _, err := s.lifecycleStateAttribute(ctx, o.OldLifecycleState); err != nil {
			return httpError{http.StatusBadRequest, err.Error()}
		}
	}
	return nil
}

// lifecycleStateAttribute is the lifecycle state attribute, or an error when
// there is none or state is not one of its options.
func (s *Server) lifecycleStateAttribute(ctx context.Context, state string) (*store.AssetAttribute, error) {
	a, err := s.store.GetAssetAttribute(ctx, lifecycleStateAttribute)
	if err != nil {
		return nil, err
	}
	if a == nil {
		return nil, errors.New("there is no lifecycle_state attribute; add the lifecycle attributes first")
	}
	if err := validateAttributeValue(*a, state); err != nil {
		return nil, fmt.Errorf("%s: %w", a.Label, err)
	}
	return a, nil
}

// carryReplacement copies what the job's options ask for to the new
// endpoint, as the caller in ctx.
func (s *Server) carryReplacement(ctx context.Context, job store.DeviceReplacement) []replResult {
	var out []replResult
	add := func(kind, none string, results []replResult, err error) {
		switch {
		case err != nil:
			s.logger.Warn("device replacement carry over failed", "id", job.ID, "kind", kind, "error", err)
			results = append(results, replResult{Status: replFailed, Detail: err.Error()})
		case len(results) == 0:
			results = []replResult{{Status: replNothing, Detail: none}}
		}
		for _, r := range results {
			r.Kind = kind
			out = append(out, r)
		}
	}
	if job.Options.CarryGroups {
		res, err := s.carryGroups(ctx, job)
		add("group", job.OldHostname+" is in no manual computer group", res, err)
	}
	if job.Options.CarryAttributes {
		res, err := s.carryAttributes(ctx, job)
		add("attribute", job.OldHostname+" has no owner or location set", res, err)
	}
	if job.Options.CarryRequests {
		res, err := s.carryRequests(ctx, job)
		add("request", job.OldHostname+" has no approved Self Service request", res, err)
	}
	return out
}

func (s *Server) carryAudit(ctx context.Context, job store.DeviceReplacement, action, target string, detail map[string]any) {
	detail["replacement_id"], detail["from_agent_id"] = job.ID, job.OldAgentID
	s.audit(ctx, auditEvent{Action: action, Actor: job.RequestedBy, Target: target, AgentID: job.NewAgentID, Severity: "notice", Detail: detail})
}

func (s *Server) carryGroups(ctx context.Context, job store.DeviceReplacement) (out []replResult, err error) {
	groups, err := s.store.ListComputerGroups(ctx)
	if err != nil {
		return nil, err
	}
	for _, g := range groups {
		if g.Kind != "static" || !slices.Contains(g.MemberIDs, job.OldAgentID) {
			continue
		}
		if slices.Contains(g.MemberIDs, job.NewAgentID) {
			out = append(out, replResult{Name: g.Name, Status: replKept, Detail: "Already a member"})
			continue
		}
		// Membership is access control: the same rule as saving the group.
		proposed := g
		proposed.MemberIDs = append(slices.Clone(g.MemberIDs), job.NewAgentID)
		if err := s.checkGroupChange(ctx, &g, &proposed); err != nil {
			var refused errGroupScope
			if !errors.As(err, &refused) {
				return out, err
			}
			s.audit(ctx, auditEvent{Action: "group.member_add.denied", Actor: job.RequestedBy, Target: g.Name, AgentID: job.NewAgentID,
				Outcome: "denied", Severity: "warning", Detail: map[string]any{"replacement_id": job.ID, "reason": refused.msg}})
			out = append(out, replResult{Name: g.Name, Status: replRefused, Detail: refused.msg})
			continue
		}
		added, err := s.store.AddStaticGroupMember(ctx, g.ID, job.NewAgentID)
		if err != nil {
			return out, err
		}
		if !added {
			out = append(out, replResult{Name: g.Name, Status: replFailed, Detail: "The group was changed or deleted meanwhile"})
			continue
		}
		s.carryAudit(ctx, job, "group.member_add", g.Name, map[string]any{"group_id": g.ID})
		out = append(out, replResult{Name: g.Name, Status: replDone})
		s.invalidateAccess()
	}
	return out, nil
}

func (s *Server) carryAttributes(ctx context.Context, job store.DeviceReplacement) (out []replResult, err error) {
	from, err := s.store.AttributeValuesFor(ctx, job.OldAgentID)
	if err != nil {
		return nil, err
	}
	to, err := s.store.AttributeValuesFor(ctx, job.NewAgentID)
	if err != nil {
		return nil, err
	}
	attrs, err := s.store.ListAssetAttributes(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range attrs {
		value := from[a.ID]
		if value == "" || !slices.Contains(carriedAttributes, a.Name) {
			continue
		}
		if have := to[a.ID]; have != "" {
			// Set on purpose for this machine, by somebody who had it in
			// front of them.
			out = append(out, replResult{Name: a.Label, Status: replKept, Detail: "Already set to " + have})
			continue
		}
		if err := s.store.SetAssetAttributeValue(ctx, job.NewAgentID, a.ID, value, job.RequestedBy); err != nil {
			return out, err
		}
		s.carryAudit(ctx, job, "asset_attribute.set", job.NewHostname, map[string]any{"attribute": a.Name, "value": value})
		out = append(out, replResult{Name: a.Label, Status: replDone, Detail: value})
	}
	return out, nil
}

func (s *Server) carryRequests(ctx context.Context, job store.DeviceReplacement) (out []replResult, err error) {
	reqs, err := s.store.ApprovedCatalogRequestsFor(ctx, job.OldAgentID)
	if err != nil {
		return nil, err
	}
	for _, r := range reqs {
		if ok, err := s.contentAllowed(ctx, "packages", r.ItemID); err != nil {
			return out, err
		} else if !ok {
			out = append(out, replResult{Name: r.ItemName, Status: replRefused, Detail: "Not in a content set your roles grant"})
			continue
		}
		// The new approval is the requester's own: it is their rights that
		// grant it. The reason keeps whose decision it repeats.
		reason := strings.TrimSpace(r.Reason + fmt.Sprintf(" (carried over from %s, approved by %s)", job.OldHostname, firstNonEmpty(r.DecidedBy, "unknown")))
		id := idgen.New("creq-")
		copied, err := s.store.CopyCatalogApproval(ctx, r.ID, id, job.NewAgentID, reason, job.RequestedBy)
		if err != nil {
			return out, err
		}
		if !copied {
			has, err := s.store.ApprovedRequestExists(ctx, r.ItemID, job.NewAgentID)
			if err != nil {
				return out, err
			}
			if has {
				out = append(out, replResult{Name: r.ItemName, Status: replKept, Detail: "Already approved"})
			} // else revoked since it was listed: nothing to carry
			continue
		}
		s.carryAudit(ctx, job, "catalog_request.approved", r.ItemName, map[string]any{"request_id": id, "item_id": r.ItemID,
			"from_request_id": r.ID, "requested_by": r.RequestedBy, "approved_by": r.DecidedBy})
		out = append(out, replResult{Name: r.ItemName, Status: replDone})
	}
	return out, nil
}

// replacementRequester is a context acting as whoever started the job, with
// the rights they have now. It never builds on a request's context: whoever
// is looking at the job must not lend it theirs.
func (s *Server) replacementRequester(ctx context.Context, job store.DeviceReplacement) (context.Context, error) {
	if job.RequestedToken != "" {
		return s.auth.TokenContext(ctx, job.RequestedToken)
	}
	pctx, ok := s.endpointActionPrincipal(ctx, job.RequestedBy)
	if !ok {
		return nil, errors.New(firstNonEmpty(job.RequestedBy, "the requester") + " no longer exists or is inactive")
	}
	return pctx, nil
}

// settleOldEndpoint does what the job's options ask for the old endpoint,
// now that status is how the job ended. Anything but a completed job leaves
// it alone: it may be the only machine with the software still on it.
func (s *Server) settleOldEndpoint(job store.DeviceReplacement, status string) []replResult {
	o := job.Options
	all := func(status, detail string) (out []replResult) {
		if o.OldLifecycleState != "" {
			out = append(out, replResult{Kind: lifecycleStateAttribute, Name: o.OldLifecycleState, Status: status, Detail: detail})
		}
		if o.RetireOld {
			out = append(out, replResult{Kind: "retire", Name: job.OldHostname, Status: status, Detail: detail})
		}
		return out
	}
	if !replacementTouchesOld(o) {
		return nil
	}
	if status != "completed" {
		return all(replSkipped, "The replacement did not complete, so "+job.OldHostname+" was left as it is")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return all(replFailed, err.Error())
	}
	i := slices.IndexFunc(agents, func(a store.AgentRecord) bool { return a.AgentID == job.OldAgentID })
	if i < 0 {
		return all(replFailed, job.OldHostname+" is no longer in the inventory")
	}
	oldA := agents[i]
	rctx, err := s.replacementRequester(ctx, job)
	if err != nil {
		return all(replRefused, err.Error())
	}
	if may, err := s.auth.HasPermission(rctx, auth.CurrentUser(rctx), auth.PermDeployManage); err != nil {
		return all(replFailed, err.Error())
	} else if !may {
		return all(replRefused, job.RequestedBy+" no longer has the "+auth.PermDeployManage+" permission")
	}
	if err := s.checkReplacementOptions(rctx, store.DeviceReplacementOptions{RetireOld: o.RetireOld, OldLifecycleState: o.OldLifecycleState}, oldA); err != nil {
		return all(replRefused, err.Error())
	}
	var out []replResult
	if o.OldLifecycleState != "" {
		r := replResult{Kind: lifecycleStateAttribute, Name: o.OldLifecycleState, Status: replDone}
		a, err := s.lifecycleStateAttribute(ctx, o.OldLifecycleState)
		if err == nil {
			err = s.store.SetAssetAttributeValue(ctx, job.OldAgentID, a.ID, o.OldLifecycleState, job.RequestedBy)
		}
		if err != nil {
			r.Status, r.Detail = replFailed, err.Error()
		} else {
			s.audit(ctx, auditEvent{Action: "asset_attribute.set", Actor: job.RequestedBy, AgentID: job.OldAgentID, Target: job.OldHostname, Severity: "notice",
				Detail: map[string]any{"attribute": lifecycleStateAttribute, "value": o.OldLifecycleState, "replacement_id": job.ID}})
		}
		out = append(out, r)
	}
	if o.RetireOld {
		r := replResult{Kind: "retire", Name: job.OldHostname, Status: replDone}
		reason := "replaced by " + job.NewHostname
		if !oldA.Managed {
			r.Status, r.Detail = replKept, "Already retired"
		} else if err := s.store.SetAgentManaged(ctx, job.OldAgentID, false, reason); err != nil {
			r.Status, r.Detail = replFailed, err.Error()
		} else {
			s.audit(ctx, auditEvent{Action: "asset.retire", Actor: job.RequestedBy, AgentID: job.OldAgentID, Target: job.OldHostname, Severity: "notice",
				Detail: map[string]any{"reason": reason, "replacement_id": job.ID}})
			s.refreshAgentHub(ctx)
			if oldA.Online {
				// Any endpoint that reports is managed again.
				r.Detail = "It is still online and returns to management when it next reports; turn it off or remove its agent"
			}
		}
		out = append(out, r)
	}
	return out
}

// replacementOptionLine is one option result in words, for the report.
func replacementOptionLine(r replResult) string {
	what := map[string]string{"group": "Computer group", "attribute": "Attribute", "request": "Self Service request",
		lifecycleStateAttribute: "Lifecycle state of the old endpoint", "retire": "Retire the old endpoint"}[r.Kind]
	line := what
	if r.Name != "" {
		line += " " + r.Name
	}
	line += ": " + map[string]string{replDone: "done", replKept: "already there", replNothing: "nothing to carry over", replSkipped: "not done",
		replRefused: "refused", replFailed: "failed", replPending: "pending"}[r.Status]
	if r.Detail != "" {
		line += " (" + safeTruncate(strings.ReplaceAll(r.Detail, "\n", " "), 200) + ")"
	}
	return line
}
