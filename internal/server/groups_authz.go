package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Changing a computer group when your management rights are limited.
//
// Management rights are the members of the groups a role names, so a
// group's membership is access control. groups.manage was the only check
// on saving one: a user limited to "Site A" who could manage groups added
// any endpoint to Site A and then deployed to it. Removing endpoints is
// no better: a group can also be what an approval policy, a jump policy,
// a maintenance window or an action group applies to, and taking an
// endpoint out of it lifts that guardrail.
//
// So, for a caller whose management rights do not cover the whole fleet:
//
//   - a group that decides access (named by a role, an action group, an
//     approval policy, a jump policy or a maintenance window) is changed
//     and deleted only by someone whose rights do cover it, as roles are
//     granted only within the granter's own rights (checkGrantable);
//   - any other group may be changed only if every endpoint in it, before
//     and after the change, is one the caller manages. A dynamic group is
//     checked against what its rules match now.
//
// Administrators and roles without management rights are unaffected.

// groupAccessReferences names what uses the group to decide access.
func (s *Server) groupAccessReferences(ctx context.Context, groupID string) ([]string, error) {
	var refs []string
	roles, err := s.store.ListRoles(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range roles {
		if slices.Contains(r.ComputerGroupIDs, groupID) {
			refs = append(refs, "role "+r.Name)
		}
	}
	ags, err := s.store.ListActionGroups(ctx)
	if err != nil {
		return nil, err
	}
	for _, a := range ags {
		if slices.Contains(a.GroupIDs, groupID) {
			refs = append(refs, a.Module+" action group")
		}
	}
	aps, err := s.store.ListApprovalPolicies(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range aps {
		if slices.Contains(p.GroupIDs, groupID) {
			refs = append(refs, "approval policy "+p.Name)
		}
	}
	jps, err := s.store.ListJumpPolicies(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range jps {
		if slices.Contains(p.GroupIDs, groupID) {
			refs = append(refs, "jump policy "+p.Name)
		}
	}
	mws, err := s.store.ListMaintenanceWindows(ctx)
	if err != nil {
		return nil, err
	}
	for _, m := range mws {
		if slices.Contains(m.GroupIDs, groupID) {
			refs = append(refs, "maintenance window "+m.Name)
		}
	}
	return refs, nil
}

// errGroupScope is a refusal to show the caller as 403.
type errGroupScope struct{ msg string }

func (e errGroupScope) Error() string { return e.msg }

// checkGroupChange decides whether the caller may turn existing (nil when
// creating) into proposed (nil when deleting). It returns errGroupScope
// for a refusal and any other error when the check could not be made.
func (s *Server) checkGroupChange(ctx context.Context, existing, proposed *store.ComputerGroup) error {
	scope, err := s.endpointScope(ctx)
	if err != nil {
		return err
	}
	if scope == nil {
		return nil
	}
	// Endpoints deleted since stay listed in a static group. They are nobody's
	// to manage, so the ones already in it do not count.
	var gone map[string]bool
	if existing != nil && existing.Kind == "static" {
		if gone, err = s.deletedMembers(ctx, existing.MemberIDs, scope); err != nil {
			return err
		}
	}
	if existing != nil {
		refs, err := s.groupAccessReferences(ctx, existing.ID)
		if err != nil {
			return err
		}
		if len(refs) > 0 {
			return errGroupScope{fmt.Sprintf("%q decides access (%s), so only someone whose management rights cover the whole fleet can change or delete it",
				existing.Name, strings.Join(refs, ", "))}
		}
		if err := s.groupWithinScope(ctx, *existing, scope, gone, "contains"); err != nil {
			return err
		}
	}
	if proposed != nil {
		if err := s.groupWithinScope(ctx, *proposed, scope, gone, "would contain"); err != nil {
			return err
		}
	}
	return nil
}

// deletedMembers is which of a static group's members outside scope are no
// endpoint any more.
func (s *Server) deletedMembers(ctx context.Context, members []string, scope map[string]bool) (map[string]bool, error) {
	gone := map[string]bool{}
	for _, id := range members {
		if !scope[id] {
			gone[id] = true
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return nil, err
	}
	for _, a := range agents {
		delete(gone, a.AgentID)
	}
	return gone, nil
}

func (s *Server) groupWithinScope(ctx context.Context, g store.ComputerGroup, scope, gone map[string]bool, verb string) error {
	members, err := s.resolveGroupMembers(ctx, g)
	if err != nil {
		return err
	}
	var outside []string
	for _, id := range members {
		if !scope[id] && !gone[id] {
			outside = append(outside, id)
		}
	}
	if len(outside) == 0 {
		return nil
	}
	return errGroupScope{fmt.Sprintf("this group %s %d endpoint(s) outside your management rights (%s)",
		verb, len(outside), s.hostnamesFor(ctx, outside))}
}

// allowGroupChange runs checkGroupChange for a handler, writing and
// auditing a refusal. It reports whether the change may go ahead.
func (s *Server) allowGroupChange(w http.ResponseWriter, r *http.Request, existing, proposed *store.ComputerGroup, action string) bool {
	err := s.checkGroupChange(r.Context(), existing, proposed)
	if err == nil {
		return true
	}
	var refused errGroupScope
	if !errors.As(err, &refused) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return false
	}
	name := ""
	if proposed != nil {
		name = proposed.Name
	} else if existing != nil {
		name = existing.Name
	}
	s.audit(r.Context(), auditEvent{Action: action + ".denied", Actor: auth.CurrentUser(r.Context()).Username, Target: name,
		Outcome: "denied", Severity: "warning", Detail: map[string]any{"reason": refused.msg}})
	http.Error(w, refused.msg, http.StatusForbidden)
	return false
}
