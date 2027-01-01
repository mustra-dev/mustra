package server

// The routes of the macOS update policies (mdm_update_policies.go).

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

const (
	mdmPolicyCreateRoute  = "POST /api/mdm/update-policies"
	mdmPolicyPreviewRoute = "POST /api/mdm/update-policies/preview"
	mdmPolicyUpdateRoute  = "PUT /api/mdm/update-policies/{id}"
	mdmPolicyDeleteRoute  = "DELETE /api/mdm/update-policies/{id}"
)

// mdmUpdatePolicyRequest is the body that creates, changes or previews an
// update policy.
type mdmUpdatePolicyRequest struct {
	// ID, in a preview, is the policy this would change; absent for a new
	// one. Saving takes it from the address.
	ID   string `json:"id,omitempty"`
	Name string `json:"name" api:"required"`
	// GroupIDs are the computer groups, 1 to 50. There is no way to say
	// "every Mac".
	GroupIDs []string `json:"group_ids" api:"required"`
	// MajorUpgrades also takes Macs to newer major versions of macOS.
	// Without it a Mac stays on the major version it runs.
	MajorUpgrades bool `json:"major_upgrades,omitempty"`
	// Days is how long the person has, 1 to 60: the deadline is the first
	// TimeOfDay at least this many days after Apple released the version, or
	// after it was first on offer to that Mac here, whichever is later.
	Days int `json:"days" api:"required"`
	// TimeOfDay is when the deadline falls on the Mac's own clock, as 18:00.
	TimeOfDay string `json:"time_of_day" api:"required"`
	// Weekdays are the days a deadline may fall on, 0 being Sunday. Without
	// any, it may fall on every day.
	Weekdays []int `json:"weekdays,omitempty"`
	// DetailsURL is an https page the person can open to read why.
	DetailsURL string `json:"details_url,omitempty"`
	// Enabled puts the policy to work. A new policy without it is saved paused,
	// an update without it changes nothing. Paused, the deadlines it set are
	// withdrawn. A preview is always of a policy at
	// work.
	Enabled bool `json:"enabled,omitempty"`
}

// policy checks the request and turns it into a policy.
func (q mdmUpdatePolicyRequest) policy() (p store.MDMUpdatePolicy, err error) {
	bad := func(msg string) (store.MDMUpdatePolicy, error) {
		return p, httpError{http.StatusBadRequest, msg}
	}
	p = store.MDMUpdatePolicy{Name: strings.TrimSpace(q.Name), GroupIDs: cleanIDs(q.GroupIDs), MajorUpgrades: q.MajorUpgrades, Days: q.Days,
		TimeOfDay: strings.TrimSpace(q.TimeOfDay), Weekdays: slices.Compact(slices.Sorted(slices.Values(q.Weekdays))),
		DetailsURL: strings.TrimSpace(q.DetailsURL), Enabled: q.Enabled}
	at, terr := time.Parse("15:04", p.TimeOfDay)
	switch {
	case p.Name == "" || utf8.RuneCountInString(p.Name) > 120:
		return bad("name must have 1 to 120 characters")
	case len(p.GroupIDs) == 0:
		return bad("choose at least one computer group; a policy never means every Mac")
	case len(p.GroupIDs) > 50:
		return bad("a policy takes 50 computer groups at most")
	case p.Days < 1 || p.Days > mdmPolicyDaysMax:
		return bad(fmt.Sprintf("days must be between 1 and %d", mdmPolicyDaysMax))
	case terr != nil:
		return bad("time_of_day must be a time such as 18:00")
	case slices.ContainsFunc(p.Weekdays, func(d int) bool { return d < 0 || d > 6 }):
		return bad("weekdays go from 0 (Sunday) to 6 (Saturday)")
	}
	p.TimeOfDay = at.Format("15:04")
	if err := mdm.ValidateDetailsURL(p.DetailsURL); err != nil {
		return bad(err.Error())
	}
	return p, nil
}

func (s *Server) mdmPolicyGroupsExist(ctx context.Context, p store.MDMUpdatePolicy) error {
	for _, id := range p.GroupIDs {
		g, err := s.store.GetComputerGroup(ctx, id)
		if err != nil {
			return err
		}
		if g == nil {
			return httpError{http.StatusNotFound, store.ErrMDMPolicyGroupGone.Error()}
		}
	}
	return nil
}

// resolveMDMPolicy is the gate's view of saving, previewing or deleting a
// policy: every endpoint now in its groups, and in those of the policy it
// changes, so nobody undoes a policy for endpoints they do not manage. The
// decision an approval is asked for is putting the policy to work; pausing,
// deleting and a preview restart no Mac.
func resolveMDMPolicy(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	ctx := r.Context()
	a := endpointAction{Module: "mdm", ApprovalByCaller: true}
	var groupIDs []string
	id, preview := r.PathValue("id"), strings.HasSuffix(r.URL.Path, "/preview")
	if r.Method != http.MethodDelete {
		var req mdmUpdatePolicyRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return a, httpError{http.StatusBadRequest, "invalid JSON body"}
		}
		p, err := req.policy()
		if err != nil {
			return a, err
		}
		if err := s.mdmPolicyGroupsExist(ctx, p); err != nil {
			return a, err
		}
		groupIDs = p.GroupIDs
		if preview {
			id = req.ID
		}
		if a.Summary, err = s.mdmPolicySummary(ctx, p); err != nil {
			return a, err
		}
		a.ApprovalByCaller = preview || !p.Enabled
	}
	if id != "" {
		old, err := s.store.GetMDMUpdatePolicy(ctx, id)
		if err != nil {
			return a, err
		}
		if old == nil {
			return a, httpError{http.StatusNotFound, "no such update policy"}
		}
		if r.Method == http.MethodDelete {
			// Taking a policy back needs no action group: it could otherwise
			// keep a policy alive that it has come to forbid.
			a.Module, a.Summary = "", "Delete the macOS update policy "+old.Name
		}
		groupIDs = append(slices.Clone(groupIDs), old.GroupIDs...)
	}
	a.Fleet = func(ctx context.Context) ([]string, error) {
		if len(groupIDs) == 0 {
			return nil, nil
		}
		return s.groupMembers(ctx, groupIDs)
	}
	return a, nil
}

// mdmPolicySummary is what an approver reads.
func (s *Server) mdmPolicySummary(ctx context.Context, p store.MDMUpdatePolicy) (string, error) {
	names := make([]string, 0, len(p.GroupIDs))
	for _, id := range p.GroupIDs {
		g, err := s.store.GetComputerGroup(ctx, id)
		if err != nil {
			return "", err
		}
		if g != nil {
			names = append(names, g.Name)
		}
	}
	which := "within the major version it runs"
	if p.MajorUpgrades {
		which = "newer major versions included"
	}
	on := ""
	if len(p.Weekdays) > 0 {
		var days []string
		for _, d := range p.Weekdays {
			days = append(days, time.Weekday(d).String()[:3])
		}
		on = " on " + strings.Join(days, ", ")
	}
	state := "macOS update policy"
	if !p.Enabled {
		state = "Paused macOS update policy"
	}
	return fmt.Sprintf("%s “%s”: every supervised Mac of %s, now and later, installs the newest macOS (%s) within %d day(s), at %s local time%s, and restarts",
		state, p.Name, strings.Join(names, ", "), which, p.Days, p.TimeOfDay, on), nil
}

// mdmUpdatePolicyView is an update policy as listed.
type mdmUpdatePolicyView struct {
	store.MDMUpdatePolicy
	// Deadlines counts the Macs that have a deadline from it now.
	Deadlines int `json:"deadlines"`
}

// mdmUpdatePoliciesResponse is what GET /api/mdm/update-policies answers.
type mdmUpdatePoliciesResponse struct {
	// Policies are in the order in which they decide: for a Mac that several
	// cover, the first one that may act on it does.
	Policies []mdmUpdatePolicyView `json:"policies"`
	// Active says whether Apple MDM is on; while it is off no deadline is set.
	Active bool `json:"active"`
	// VersionsCheckedAt is the date of Apple's list of versions. Without a
	// recent one it is absent, no new deadline is set, and VersionsError says
	// why the last fetch failed, if it did.
	VersionsCheckedAt *time.Time `json:"versions_checked_at,omitempty"`
	VersionsError     string     `json:"versions_error,omitempty"`
}

// GET /api/mdm/update-policies
func (s *Server) handleListMDMUpdatePolicies(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	policies, err := s.store.ListMDMUpdatePolicies(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	deadlines, err := s.store.ListMDMDeadlines(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	count := map[string]int{}
	for _, d := range deadlines {
		if !d.Declared().InstalledOn(d.OSVersion, d.BuildVersion, d.Status.SupplementalBuild) {
			count[d.PolicyID]++
		}
	}
	versions := s.mdmVersions(ctx)
	out := mdmUpdatePoliciesResponse{Policies: make([]mdmUpdatePolicyView, 0, len(policies)), Active: s.mdmActiveConfig(ctx) != nil,
		VersionsCheckedAt: versions.FetchedAt, VersionsError: versions.Error}
	for _, p := range policies {
		out.Policies = append(out.Policies, mdmUpdatePolicyView{p, count[p.ID]})
	}
	writeJSONResponse(w, out)
}

// mdmUpdatePolicyMacs is what an update policy does about each Mac.
type mdmUpdatePolicyMacs struct {
	// Policy is the policy looked at; in a preview, as it would be saved.
	Policy store.MDMUpdatePolicy `json:"policy"`
	// VersionsCheckedAt is the date of Apple's list of versions; absent when
	// there is no recent one.
	VersionsCheckedAt *time.Time `json:"versions_checked_at,omitempty"`
	// Macs are the Macs of the policy's groups and those that still have a
	// deadline from it. The state is ready (it gets a deadline with the next
	// run), in_force, up_to_date, withdraw (its deadline is taken back) or
	// left_out, with the reason.
	Macs []mdmUpdateMac `json:"macs"`
}

func (s *Server) mdmAnswerPolicyMacs(w http.ResponseWriter, ctx context.Context, policies []store.MDMUpdatePolicy, p store.MDMUpdatePolicy, as context.Context) {
	pl, err := s.mdmPlanPolicies(ctx, policies, p.ID, as)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	macs, err := s.mdmPolicyMacs(ctx, pl, p.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, mdmUpdatePolicyMacs{Policy: p, VersionsCheckedAt: pl.versions.FetchedAt, Macs: macs})
}

// GET /api/mdm/update-policies/{id}
func (s *Server) handleGetMDMUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	policies, err := s.store.ListMDMUpdatePolicies(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	i := slices.IndexFunc(policies, func(p store.MDMUpdatePolicy) bool { return p.ID == r.PathValue("id") })
	if i < 0 {
		http.Error(w, "no such update policy", http.StatusNotFound)
		return
	}
	s.mdmAnswerPolicyMacs(w, r.Context(), policies, policies[i], nil)
}

// POST /api/mdm/update-policies/preview
func (s *Server) handlePreviewMDMUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	var req mdmUpdatePolicyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.Name == "" || len(req.GroupIDs) == 0 || req.Days == 0 || req.TimeOfDay == "" {
		http.Error(w, "name, group_ids, days and time_of_day are required", http.StatusBadRequest)
		return
	}
	p, err := req.policy()
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	ctx := r.Context()
	policies, err := s.store.ListMDMUpdatePolicies(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	p.Enabled, p.UpdatedBy, p.UpdatedAt = true, auth.CurrentUser(ctx).Username, now
	if req.ID == "" {
		p.ID, p.CreatedAt, p.CreatedBy = "preview", now, p.UpdatedBy
		policies = append(policies, p)
	} else {
		i := slices.IndexFunc(policies, func(x store.MDMUpdatePolicy) bool { return x.ID == req.ID })
		if i < 0 {
			http.Error(w, "no such update policy", http.StatusNotFound)
			return
		}
		p.ID, p.CreatedAt, p.CreatedBy = req.ID, policies[i].CreatedAt, policies[i].CreatedBy
		policies[i] = p
	}
	s.mdmAnswerPolicyMacs(w, ctx, policies, p, ctx)
}

// mdmUpdatePolicySaved is what saving an update policy answers.
type mdmUpdatePolicySaved struct {
	Policy  store.MDMUpdatePolicy `json:"policy"`
	Message string                `json:"message"`
}

// POST /api/mdm/update-policies, PUT /api/mdm/update-policies/{id}
func (s *Server) handleSaveMDMUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	var req mdmUpdatePolicyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.Name == "" || len(req.GroupIDs) == 0 || req.Days == 0 || req.TimeOfDay == "" {
		http.Error(w, "name, group_ids, days and time_of_day are required", http.StatusBadRequest)
		return
	}
	p, err := req.policy()
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	ctx, u := r.Context(), auth.CurrentUser(r.Context())
	if p.Enabled {
		if s.mdmActiveConfig(ctx) == nil {
			http.Error(w, "Apple MDM is off", http.StatusConflict)
			return
		}
		if _, isToken := auth.Token(ctx); isToken || u.ID == auth.APITokenUserID {
			http.Error(w, "an update policy acts with the rights of the person who saved it last, so an API token can only save one paused", http.StatusForbidden)
			return
		}
	}
	p.ID, p.UpdatedBy = r.PathValue("id"), u.Username
	p.ApprovalID, _ = approvalGranted(ctx)
	update := p.ID != ""
	detail := map[string]any{"approval_id": p.ApprovalID}
	if update {
		old, err := s.store.GetMDMUpdatePolicy(ctx, p.ID)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if old == nil {
			http.Error(w, "no such update policy", http.StatusNotFound)
			return
		}
		if err := s.mdmDecidedSince(ctx, &old.UpdatedAt, "this policy was changed after approval was asked for; ask again"); err != nil {
			writeHTTPError(w, err)
			return
		}
		detail["before"] = mdmPolicyAudit(*old)
	} else {
		p.ID = idgen.New("mdmp-")
	}
	detail["policy_id"], detail["policy"] = p.ID, mdmPolicyAudit(p)
	// Recorded first: from here on it restarts Macs with nobody watching.
	if err := s.auditStrict(ctx, auditEvent{Action: "mdm.update_policy_saved", Actor: u.Username, Target: p.Name, Severity: "notice", Detail: detail}); err != nil {
		http.Error(w, "the change could not be recorded in the audit log, so it was not made", http.StatusServiceUnavailable)
		return
	}
	out, err := s.store.SaveMDMUpdatePolicy(ctx, p, update)
	if errors.Is(err, store.ErrMDMPolicyGroupGone) {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if out == nil {
		http.Error(w, "no such update policy", http.StatusNotFound)
		return
	}
	s.mdmKickUpdatePolicies()
	msg := "Saved. The policy is being applied to its Macs now, and again every 15 minutes."
	if !out.Enabled {
		msg = "Saved, paused. It sets no deadline, and those it set are being withdrawn."
	}
	writeJSONResponse(w, mdmUpdatePolicySaved{Policy: *out, Message: msg})
}

func mdmPolicyAudit(p store.MDMUpdatePolicy) map[string]any {
	return map[string]any{"name": p.Name, "group_ids": p.GroupIDs, "major_upgrades": p.MajorUpgrades, "days": p.Days, "time_of_day": p.TimeOfDay,
		"weekdays": p.Weekdays, "details_url": p.DetailsURL, "enabled": p.Enabled}
}

// DELETE /api/mdm/update-policies/{id}
func (s *Server) handleDeleteMDMUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.store.GetMDMUpdatePolicy(ctx, r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if p == nil {
		http.Error(w, "no such update policy", http.StatusNotFound)
		return
	}
	ok, err := s.store.DeleteMDMUpdatePolicy(ctx, p.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if ok {
		s.audit(ctx, auditEvent{Action: "mdm.update_policy_deleted", Actor: auth.CurrentUser(ctx).Username, Target: p.Name, Severity: "notice",
			Detail: map[string]any{"policy_id": p.ID, "policy": mdmPolicyAudit(*p)}})
	}
	s.mdmKickUpdatePolicies()
	writeJSONResponse(w, mdmDeleteResponse{Deleted: true})
}
