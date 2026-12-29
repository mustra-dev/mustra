package server

// Standing macOS update policies for computer groups.
//
// A policy is a rule for deadlines (mdm_declarative.go), applied every 15
// minutes and after each change to a policy. One idea carries it: a deadline
// a policy set exists only as long as a policy would still set it. So a Mac
// that leaves the group, a policy that is paused, deleted or loses its group,
// and an author who may no longer act on the Mac all end the same way, with
// the deadline withdrawn and audited. A deadline a person set is never
// touched, and one a person withdrew is not set again.
//
// For a Mac several policies cover, the oldest that may act on it decides.
// Its routes are mdm_update_policies_api.go.

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

const (
	mdmPolicyDaysMax = 60
	// mdmPolicyNotice is the least warning, in days, when a deadline is
	// worked out late: the policy was paused or changed, or another deadline
	// was in the way. A policy with fewer days gives those.
	mdmPolicyNotice = 3
	// mdmPolicyBatch is how many Macs one run gives a new deadline. The rest
	// follow with the next run.
	mdmPolicyBatch = 200
)

// What a policy means for one Mac, beside mdmMacReady and mdmMacLeftOut.
const (
	mdmMacInForce  = "in_force"
	mdmMacUpToDate = "up_to_date"
	mdmMacWithdraw = "withdraw"
)

func mdmPolicyActor(name string) string { return "update policy: " + name }

// mdmPolicyDeadline works out a deadline as the Mac's clock will show it.
// counted is the policy's own arithmetic from since, the same at every run;
// deadline is that or, when it is too close by now, the first one that still
// gives notice. Without the Mac's zone, the clock furthest ahead is taken, so
// that the person never gets less time than the policy says.
func mdmPolicyDeadline(p store.MDMUpdatePolicy, since, now time.Time, zone *time.Location) (counted, deadline string) {
	hour, _ := time.Parse("15:04", p.TimeOfDay)
	first := func(at time.Time, days int) time.Time {
		off := int(mdmFurthestZone / time.Second)
		if zone != nil {
			_, off = at.In(zone).Zone()
		}
		wall := at.UTC().Add(time.Duration(off)*time.Second).AddDate(0, 0, days)
		d := time.Date(wall.Year(), wall.Month(), wall.Day(), hour.Hour(), hour.Minute(), 0, 0, time.UTC)
		if d.Before(wall) {
			d = d.AddDate(0, 0, 1)
		}
		for range 6 {
			if len(p.Weekdays) == 0 || slices.Contains(p.Weekdays, int(d.Weekday())) {
				break
			}
			d = d.AddDate(0, 0, 1)
		}
		return d
	}
	c, d := first(since, p.Days), first(now, min(p.Days, mdmPolicyNotice))
	if c.After(d) {
		d = c
	}
	return c.Format(mdm.LocalTimeLayout), d.Format(mdm.LocalTimeLayout)
}

// mdmPolicyReach is what one policy may act on.
type mdmPolicyReach struct {
	members        map[string]bool
	scope, ceiling map[string]bool // nil: everything
	// ctx carries the person it acts as.
	ctx context.Context
	// stopped is why it can act on nothing.
	stopped string
}

// refusal says why the policy may not act on a Mac of its groups, or "".
func (r mdmPolicyReach) refusal(p store.MDMUpdatePolicy, agentID string) string {
	switch {
	case !p.Enabled:
		return "the policy is paused"
	case r.stopped != "":
		return r.stopped
	case r.scope != nil && !r.scope[agentID]:
		return "outside the management rights of " + p.UpdatedBy + ", who saved the policy"
	case r.ceiling != nil && !r.ceiling[agentID]:
		return "outside the mdm action group"
	}
	return ""
}

// mdmPolicyPlan is everything the policies are judged by, read once.
type mdmPolicyPlan struct {
	now      time.Time
	policies []store.MDMUpdatePolicy
	reach    []mdmPolicyReach // of each policy
	macs     []store.MDMPolicyMac
	versions mdmVersionList
}

// mdmPlanPolicies reads what the policies are judged by. as, when set, is who
// the policy with the ID asID acts as in place of the person who saved it: a
// preview is of what the caller's own save would do. An error means nobody
// can say what applies, so nothing must be changed.
func (s *Server) mdmPlanPolicies(ctx context.Context, policies []store.MDMUpdatePolicy, asID string, as context.Context) (*mdmPolicyPlan, error) {
	pl := &mdmPolicyPlan{now: time.Now(), policies: policies, versions: s.mdmVersions(ctx)}
	members, _, err := s.accessSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	ceiling, err := s.actionCeiling(ctx, "mdm")
	if err != nil {
		return nil, err
	}
	for _, p := range policies {
		r := mdmPolicyReach{members: agentSet(members, p.GroupIDs), ceiling: ceiling}
		if p.ID == asID && as != nil {
			r.ctx = as
		} else if p.Enabled {
			if r.ctx, r.stopped, err = s.mdmPolicyAuthor(ctx, p); err != nil {
				return nil, err
			}
		}
		if r.ctx != nil {
			if r.scope, err = s.endpointScope(r.ctx); err != nil {
				return nil, err
			}
		}
		pl.reach = append(pl.reach, r)
	}
	pl.macs, err = s.store.ListMDMPolicyMacs(ctx)
	return pl, err
}

// mdmPolicyAuthor is the person a policy acts as, with the permission and
// rights they have now, or why there is nobody. Unlike
// endpointActionPrincipal it tells a failed lookup apart: that must not
// withdraw a fleet's deadlines.
func (s *Server) mdmPolicyAuthor(ctx context.Context, p store.MDMUpdatePolicy) (context.Context, string, error) {
	u, err := s.store.GetUserByUsername(ctx, p.UpdatedBy)
	if err != nil {
		return nil, "", err
	}
	if u == nil || !u.Active {
		return nil, fmt.Sprintf("it acts as %q, who no longer exists or is inactive; save it again under an active account", p.UpdatedBy), nil
	}
	pctx := auth.WithUser(ctx, u)
	can, err := s.auth.HasPermission(pctx, u, auth.PermDeployManage)
	if err != nil {
		return nil, "", err
	}
	if !can {
		return nil, fmt.Sprintf("it acts as %s, who no longer has the %s permission", p.UpdatedBy, auth.PermDeployManage), nil
	}
	return pctx, "", nil
}

// owner is the policy that decides for a Mac, -1 when none does.
func (pl *mdmPolicyPlan) owner(m *store.MDMPolicyMac) int {
	for i, r := range pl.reach {
		if m.AgentID != "" && r.members[m.AgentID] && r.refusal(pl.policies[i], m.AgentID) == "" {
			return i
		}
	}
	return -1
}

// whyNot says why policy i does not decide for a Mac.
func (pl *mdmPolicyPlan) whyNot(i, owner int, m *store.MDMPolicyMac) string {
	p, r := pl.policies[i], pl.reach[i]
	switch {
	case p.GroupDeleted:
		return "one of the policy's computer groups was deleted, which paused it"
	case !p.Enabled || r.stopped != "":
		return r.refusal(p, m.AgentID)
	case m.AgentID == "" || !r.members[m.AgentID]:
		return "it is not in the policy's computer groups any more"
	}
	if why := r.refusal(p, m.AgentID); why != "" {
		return why
	}
	return "the policy “" + pl.policies[owner].Name + "” decides for this Mac, because it was made first"
}

// mdmPolicyStep is what a policy means for one Mac.
type mdmPolicyStep struct {
	mac mdmUpdateMac
	// seen is a version on offer to the Mac that is not recorded yet.
	seen string
	// act sets the deadline of a Mac that is ready.
	act func(context.Context) error
}

// mdmPolicyOpen is the deadline a Mac still has to meet, or nil.
func mdmPolicyOpen(m *store.MDMPolicyMac) *store.MDMOSUpdate {
	if m.Current == nil || m.Current.Declared().InstalledOn(m.OSVersion, m.BuildVersion, m.DDMStatus.SupplementalBuild) {
		return nil
	}
	return m.Current
}

func mdmPolicyMacOf(m *store.MDMPolicyMac, state, reason string) mdmUpdateMac {
	out := mdmUpdateMac{UDID: m.UDID, AgentID: m.AgentID, DeviceName: m.DeviceName, SerialNumber: m.SerialNumber, OSVersion: m.OSVersion, State: state, Reason: reason}
	if u := mdmPolicyOpen(m); u != nil {
		out.InForce = &mdmInForce{TargetVersion: u.TargetVersion, Deadline: u.Deadline, RequestedBy: u.RequestedBy, RequestedAt: u.CreatedAt}
	}
	return out
}

// mdmPolicyJudge works out what policy i, which decides for this Mac, does
// about it now.
func (s *Server) mdmPolicyJudge(ctx context.Context, pl *mdmPolicyPlan, i int, m *store.MDMPolicyMac) (st mdmPolicyStep, err error) {
	p, cur := pl.policies[i], mdmPolicyOpen(m)
	// Nothing to set. A deadline a policy set earlier goes with it.
	none := func(state, reason string) (mdmPolicyStep, error) {
		if cur != nil && cur.PolicyID != "" {
			state = mdmMacWithdraw
		}
		st.mac = mdmPolicyMacOf(m, state, reason)
		return st, nil
	}
	inForce := func(reason string) (mdmPolicyStep, error) {
		st.mac = mdmPolicyMacOf(m, mdmMacInForce, reason)
		st.mac.TargetVersion, st.mac.Deadline = cur.TargetVersion, cur.Deadline
		return st, nil
	}
	if err := mdmDeclarativeSupported(&m.MDMDevice); err != nil {
		return none(mdmMacLeftOut, err.Error())
	}
	version, posted, why := mdmPolicyVersion(pl.versions, p, m, pl.now)
	since, known := m.Seen[version]
	if version != "" && !known {
		// The person's days run from here on, also while an earlier deadline
		// is in the way.
		since, st.seen = pl.now, version
	}
	if cur != nil && cur.PolicyID == "" {
		st.mac = mdmPolicyMacOf(m, mdmMacLeftOut, "somebody set another deadline for it, which a policy does not change")
		return st, nil
	}
	if cur != nil && cur.PolicyID == p.ID && cur.PolicyTerms == p.Terms() && pl.versions.check(cur.Declared(), &m.MDMDevice) != mdm.OfferNo {
		// Kept although a newer version is out: moving the deadline each time
		// would let a Mac put off updating for as long as Apple releases.
		if version != "" && mdm.VersionNewer(version, cur.TargetVersion) {
			return inForce("macOS " + version + " follows once this one is installed")
		}
		return inForce("")
	}
	if version == "" {
		state := mdmMacLeftOut
		if why == "" {
			state = mdmMacUpToDate
		}
		return none(state, why)
	}
	if slices.Contains(m.Withdrawn, version) {
		return none(mdmMacLeftOut, "somebody withdrew the deadline for macOS "+version+" from this Mac; the policy goes on with the next version")
	}

	if day, err := time.Parse(time.DateOnly, posted); err == nil && day.After(since) {
		since = day
	}
	// A Mac that was erased or enrolled again starts over.
	if m.EnrolledAt.After(since) {
		since = m.EnrolledAt
	}
	zone, err := s.mdmZone(ctx, &m.MDMDevice)
	if err != nil {
		return st, err
	}
	counted, deadline := mdmPolicyDeadline(p, since, pl.now, zone)
	if cur != nil && cur.TargetVersion == version && cur.TargetBuild == "" && cur.Deadline == counted && cur.DetailsURL == p.DetailsURL {
		return inForce("")
	}
	asks := &mdmPolicyAsks{policy: &p}
	if m.Current != nil {
		asks.before = m.Current.ID
	}
	req := mdmUpdatesRequest{Action: mdmSetDeadline, Replace: true, policy: asks,
		Update: &mdmOSUpdateRequest{TargetVersion: version, Deadline: deadline, DetailsURL: p.DetailsURL}}
	if st.mac, st.act, err = s.mdmJudgeUpdate(ctx, req, mdmBulkTarget{m.UDID, &m.MDMDevice}, pl.versions); err != nil {
		return st, err
	}
	if st.act == nil {
		// Judged on newer data than the plan's; the next run looks again.
		return st, nil
	}
	st.mac.TargetVersion, st.mac.Deadline = version, deadline
	if zone == nil {
		st.mac.Reason = "its time zone is not known, so its days are counted on the clock furthest ahead"
	}
	return st, nil
}

// mdmPolicyVersion is the version a policy wants on a Mac and the day Apple
// released it. Without one, why is the reason, "" when the Mac has the newest.
func mdmPolicyVersion(l mdmVersionList, p store.MDMUpdatePolicy, m *store.MDMPolicyMac, now time.Time) (version, posted, why string) {
	if len(l.Versions) == 0 {
		why = "mustra has no recent list of the versions Apple offers, and a policy does not guess one"
		if l.Error != "" {
			why += "; the last try failed: " + l.Error
		}
		return "", "", why
	}
	model := mdmModelID(m.DDMStatus, m.DeviceInfo)
	if model == "" {
		return "", "", "it has not said which model it is, so mustra cannot tell what Apple offers it; send it Device information"
	}
	major := mdm.Major(m.OSVersion)
	if p.MajorUpgrades {
		major = 0
	}
	version, posted = l.Versions.Newest(model, major, now)
	switch {
	case version == "" && major == 0:
		return "", "", "Apple offers no version to this model"
	case version == "":
		return "", "", fmt.Sprintf("Apple offers no version of macOS %d to this model any more, and the policy allows no newer major version", major)
	case !mdm.VersionNewer(version, m.OSVersion):
		return "", "", ""
	}
	return version, posted, ""
}

// mdmKickUpdatePolicies applies the policies after a change to one, apart
// from the request that made it: a group can hold thousands of Macs.
func (s *Server) mdmKickUpdatePolicies() {
	go s.mdmRunUpdatePolicies(context.Background())
}

// mdmRunUpdatePolicies brings the Macs' deadlines in line with the policies.
// A run that is cut short does no harm: the next one works everything out
// again from what is stored.
func (s *Server) mdmRunUpdatePolicies(ctx context.Context) {
	wake, err := s.mdmApplyPolicies(ctx)
	if err != nil {
		s.logger.Warn("apple mdm: the update policies could not be applied", "error", err)
	}
	s.mdmPushAll(ctx, wake)
}

func (s *Server) mdmApplyPolicies(ctx context.Context) (wake []string, err error) {
	s.mdmRT.policyMu.Lock()
	defer s.mdmRT.policyMu.Unlock()
	policies, err := s.store.ListMDMUpdatePolicies(ctx)
	if err != nil {
		return nil, err
	}
	pl, err := s.mdmPlanPolicies(ctx, policies, "", nil)
	if err != nil {
		return nil, err
	}
	// With Apple MDM off nothing is set, but what is taken back is recorded,
	// to be fetched when it is on again.
	active := s.mdmActiveConfig(ctx) != nil
	counts := make([]mdmPolicyCounts, len(policies))
	var readyMacs []mdmPolicyStep
	var readyOwner []int
	var seenMacs, seenVersions []string
	withdraw := func(m *store.MDMPolicyMac, i int, reason string) {
		cur := m.Current
		if _, err := s.mdmTakeBack(ctx, &m.MDMDevice, cur, cur.RequestedBy, reason); err != nil {
			s.logger.Warn("apple mdm: a policy's deadline could not be withdrawn", "udid", m.UDID, "update", cur.ID, "error", err)
			return
		}
		wake = append(wake, m.UDID)
		if i >= 0 {
			counts[i].withdrawn++
		}
	}
	for k := range pl.macs {
		m := &pl.macs[k]
		i := pl.owner(m)
		if i < 0 {
			if cur := mdmPolicyOpen(m); cur != nil && cur.PolicyID != "" {
				at := slices.IndexFunc(policies, func(p store.MDMUpdatePolicy) bool { return p.ID == cur.PolicyID })
				reason := "the policy was deleted"
				if at >= 0 {
					reason = pl.whyNot(at, i, m)
				}
				withdraw(m, at, reason)
			}
			continue
		}
		st, err := s.mdmPolicyJudge(ctx, pl, i, m)
		if err != nil {
			s.logger.Warn("apple mdm: a Mac could not be judged by its update policy", "udid", m.UDID, "policy", policies[i].Name, "error", err)
			counts[i].failed++
			continue
		}
		if st.seen != "" && active {
			seenMacs, seenVersions = append(seenMacs, m.UDID), append(seenVersions, st.seen)
		}
		switch st.mac.State {
		case mdmMacReady:
			readyMacs, readyOwner = append(readyMacs, st), append(readyOwner, i)
		case mdmMacWithdraw:
			withdraw(m, i, st.mac.Reason)
		case mdmMacInForce:
			counts[i].inForce++
		case mdmMacUpToDate:
			counts[i].upToDate++
		default:
			counts[i].leftOut++
		}
	}
	// Before any deadline that counts from it.
	if err := s.store.NoteMDMVersionsSeen(ctx, seenMacs, seenVersions, pl.now); err != nil {
		return wake, err
	}
	set := 0
	for k, st := range readyMacs {
		c := &counts[readyOwner[k]]
		if !active || set >= mdmPolicyBatch {
			c.waiting++
			continue
		}
		set++
		if err := st.act(pl.reach[readyOwner[k]].ctx); err != nil {
			s.logger.Warn("apple mdm: an update policy could not set a deadline", "udid", st.mac.UDID, "error", err)
			c.failed++
			continue
		}
		c.set++
		wake = append(wake, st.mac.UDID)
	}
	for i, p := range policies {
		stopped := pl.reach[i].stopped
		news, err := s.store.NoteMDMUpdatePolicyRun(ctx, p, counts[i].text(p, active), stopped)
		if err != nil {
			return wake, err
		}
		if news {
			s.audit(ctx, auditEvent{Action: "mdm.update_policy_stopped", Actor: "system", Target: p.Name, Outcome: "failed", Severity: "warning",
				Detail: map[string]any{"policy_id": p.ID, "author": p.UpdatedBy, "reason": stopped, "withdrawn": counts[i].withdrawn}})
			s.notify(ctx, "warning", "Apple MDM", "A macOS update policy has stopped", p.Name+": "+stopped, "/mdm#updates")
		}
	}
	return wake, nil
}

type mdmPolicyCounts struct{ set, inForce, upToDate, leftOut, waiting, withdrawn, failed int }

func (c mdmPolicyCounts) text(p store.MDMUpdatePolicy, active bool) string {
	var parts []string
	for _, x := range []struct {
		n    int
		what string
	}{{c.set, "given a deadline"}, {c.inForce, "with one already"}, {c.upToDate, "up to date"}, {c.leftOut, "left out"},
		{c.waiting, "waiting for the next run"}, {c.withdrawn, "withdrawn"}, {c.failed, "failed"}} {
		if x.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", x.n, x.what))
		}
	}
	switch {
	case !p.Enabled:
		parts = append([]string{"Paused"}, parts...)
	case !active:
		parts = append([]string{"Apple MDM is off"}, parts...)
	case len(parts) == 0:
		parts = []string{"No enrolled Mac to look after"}
	}
	return strings.Join(parts, " · ")
}

// mdmPolicyMacs says what the policy with this ID means for each Mac of its
// groups, and for each that still has a deadline from it.
func (s *Server) mdmPolicyMacs(ctx context.Context, pl *mdmPolicyPlan, id string) ([]mdmUpdateMac, error) {
	i := slices.IndexFunc(pl.policies, func(p store.MDMUpdatePolicy) bool { return p.ID == id })
	p, out := pl.policies[i], []mdmUpdateMac{}
	for k := range pl.macs {
		m := &pl.macs[k]
		owner := pl.owner(m)
		if owner == i {
			st, err := s.mdmPolicyJudge(ctx, pl, i, m)
			if err != nil {
				return nil, err
			}
			out = append(out, st.mac)
			continue
		}
		cur := mdmPolicyOpen(m)
		mine := cur != nil && cur.PolicyID == p.ID
		if !mine && (m.AgentID == "" || !pl.reach[i].members[m.AgentID]) {
			continue
		}
		state := mdmMacLeftOut
		if mine && owner < 0 {
			state = mdmMacWithdraw
		}
		out = append(out, mdmPolicyMacOf(m, state, pl.whyNot(i, owner, m)))
	}
	rest, err := s.mdmMacsNotEnrolled(ctx, p.GroupIDs)
	return append(out, rest...), err
}
