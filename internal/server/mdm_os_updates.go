package server

// macOS update deadlines and update settings for several Macs at once.
//
// This is a one-time action on the Macs named, not a policy (that is
// mdm_update_policies.go): a preview
// resolves a computer group to its Macs, and the request that follows names
// those Macs. So what is approved is what was looked at, a group that
// changed or was deleted meanwhile changes nothing, and a Mac that joins the
// group later is told nothing.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

const (
	mdmUpdatesRoute        = "POST /api/mdm/os-updates"
	mdmUpdatesPreviewRoute = "POST /api/mdm/os-updates/preview"

	mdmSetDeadline      = "set_deadline"
	mdmWithdrawDeadline = "withdraw_deadline"
	mdmSetSettings      = "set_settings"
	mdmClearSettings    = "clear_settings"

	// mdmSummaryNames is how many Macs an approval request names.
	mdmSummaryNames = 20
)

// What happened, or would happen, to one Mac of a request.
const (
	mdmMacReady   = "ready"
	mdmMacDone    = "done"
	mdmMacLeftOut = "left_out"
	mdmMacFailed  = "failed"
)

// mdmUpdatesRequest is the body of POST /api/mdm/os-updates and of its
// preview.
type mdmUpdatesRequest struct {
	// Action is set_deadline, withdraw_deadline, set_settings or
	// clear_settings.
	Action string `json:"action" api:"required"`
	// UDIDs are the Macs, at most 200.
	UDIDs []string `json:"udids,omitempty"`
	// GroupID previews the enrolled Macs of a computer group in place of
	// UDIDs. Only the preview takes it: the request itself names the Macs the
	// preview listed.
	GroupID string `json:"group_id,omitempty"`
	// Update is the version and deadline of set_deadline.
	Update *mdmOSUpdateRequest `json:"update,omitempty"`
	// Settings are the update settings of set_settings. They take the place
	// of all the ones set before.
	Settings *mdm.UpdateSettings `json:"settings,omitempty"`
	// Replace also changes Macs that have another deadline, or other
	// settings, already. Without it they are left out.
	Replace bool `json:"replace,omitempty"`
	// policy is set when an update policy asks, not a request.
	policy *mdmPolicyAsks
}

// mdmPolicyAsks is an update policy setting one Mac's deadline.
type mdmPolicyAsks struct {
	policy *store.MDMUpdatePolicy
	// before is the ID of the deadline it decided to replace, "" for none.
	// Another one by now is a person's decision made meanwhile.
	before string
}

func (q mdmUpdatesRequest) validate(preview bool) error {
	bad := func(msg string) error { return httpError{http.StatusBadRequest, msg} }
	switch q.Action {
	case mdmSetDeadline:
		if q.Update == nil {
			return bad("set_deadline needs update, with target_version and deadline")
		}
		if err := q.Update.update().Validate(); err != nil {
			return bad(err.Error())
		}
	case mdmSetSettings:
		if q.Settings == nil {
			return bad("set_settings needs settings")
		}
		if err := q.Settings.Validate(); err != nil {
			return bad(err.Error())
		}
	case mdmWithdrawDeadline, mdmClearSettings:
	default:
		return bad("action must be set_deadline, withdraw_deadline, set_settings or clear_settings")
	}
	if !preview && strings.TrimSpace(q.GroupID) != "" {
		return bad("preview the computer group first, then name the Macs the preview listed (udids)")
	}
	return nil
}

func (q mdmUpdatesRequest) summary(targets []mdmBulkTarget) string {
	what := ""
	switch q.Action {
	case mdmSetDeadline:
		what = "Install " + mdmDeadlineText(q.Update.update())
		if q.Update.AllowUnlisted {
			what += ", also where Apple does not offer it"
		}
	case mdmWithdrawDeadline:
		what = "Withdraw the macOS update deadline"
	case mdmSetSettings:
		b, _ := json.Marshal(q.Settings)
		what = "Set macOS update settings " + string(b)
	case mdmClearSettings:
		what = "Remove the macOS update settings"
	}
	if q.Replace {
		what += ", replacing what is set"
	}
	names := make([]string, 0, mdmSummaryNames)
	for _, t := range targets[:min(len(targets), mdmSummaryNames)] {
		name := t.UDID
		if t.Device != nil {
			name = mdmDeviceLabel(t.Device)
		}
		names = append(names, name)
	}
	list := strings.Join(names, ", ")
	if more := len(targets) - len(names); more > 0 {
		list += fmt.Sprintf(" and %d more", more)
	}
	return fmt.Sprintf("%s on %d Mac(s): %s", what, len(targets), list)
}

// mdmUpdateMac is one Mac of a request.
type mdmUpdateMac struct {
	// UDID is absent for a Mac of the group that is not enrolled in Apple MDM.
	UDID         string `json:"udid,omitempty"`
	AgentID      string `json:"agent_id,omitempty"`
	DeviceName   string `json:"device_name"`
	SerialNumber string `json:"serial_number,omitempty"`
	OSVersion    string `json:"os_version,omitempty"`
	// State is ready (in a preview: it would be done), done, left_out or
	// failed; Reason says why for the last two. For an update policy it can
	// also be in_force (it has the policy's deadline), up_to_date, or withdraw
	// (the policy takes its deadline back; Reason says why).
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
	// TargetVersion and Deadline, in the Mac's local time, are what an update
	// policy sets or has set; absent for a request that names them itself.
	TargetVersion string `json:"target_version,omitempty"`
	Deadline      string `json:"deadline,omitempty"`
	// LocalTime is the Mac's clock now, and DeadlineAt the moment its clock
	// reaches the deadline. Both are absent when the Mac's time zone is not
	// known.
	LocalTime  string     `json:"local_time,omitempty"`
	TimeZone   string     `json:"time_zone,omitempty"`
	DeadlineAt *time.Time `json:"deadline_at,omitempty"`
	// Availability says whether Apple offers the version to this Mac:
	// offered, not_offered, unknown_model (the Mac has not said which model
	// it is) or unchecked (there is no recent list).
	Availability string `json:"availability,omitempty"`
	// InForce is the deadline the Mac had before this request.
	InForce *mdmInForce `json:"in_force,omitempty"`
	// Settings are the update settings the Mac had before this request.
	Settings *mdm.UpdateSettings `json:"settings,omitempty"`
}

// mdmInForce is a deadline a Mac already has.
type mdmInForce struct {
	TargetVersion string `json:"target_version"`
	// Deadline is the Mac's local time.
	Deadline    string    `json:"deadline"`
	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
}

// mdmUpdatesResponse is what POST /api/mdm/os-updates and its preview
// answer.
type mdmUpdatesResponse struct {
	Message string `json:"message"`
	// Ready counts the Macs a preview would act on, Done those acted on.
	Ready   int `json:"ready"`
	Done    int `json:"done"`
	LeftOut int `json:"left_out"`
	Failed  int `json:"failed"`
	// VersionsCheckedAt is the date of Apple's list the version was checked
	// against; absent when it was not checked.
	VersionsCheckedAt *time.Time     `json:"versions_checked_at,omitempty"`
	Macs              []mdmUpdateMac `json:"macs"`
}

func (o *mdmUpdatesResponse) add(m mdmUpdateMac) {
	switch m.State {
	case mdmMacReady:
		o.Ready++
	case mdmMacDone:
		o.Done++
	case mdmMacLeftOut:
		o.LeftOut++
	case mdmMacFailed:
		o.Failed++
	}
	o.Macs = append(o.Macs, m)
}

// resolveMDMUpdates is the gate's view of such a request: every Mac in it,
// so that one out of reach refuses the request as it would on its own. A
// preview, and withdrawing (see resolveMDMWithdraw), wait for no approval.
func resolveMDMUpdates(preview bool) func(*Server, *http.Request, []byte) (endpointAction, error) {
	return func(s *Server, r *http.Request, body []byte) (endpointAction, error) {
		var a endpointAction
		var req mdmUpdatesRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return a, httpError{http.StatusBadRequest, "invalid JSON body"}
		}
		if err := req.validate(preview); err != nil {
			return a, err
		}
		ctx := r.Context()
		targets, err := s.mdmTargets(ctx, req.UDIDs, req.GroupID)
		if err != nil {
			return a, err
		}
		a.Summary = req.summary(targets)
		a.ApprovalByCaller = preview || req.Action == mdmWithdrawDeadline
		scope, err := s.endpointScope(ctx)
		if err != nil {
			return a, err
		}
		ceiling, err := s.actionCeiling(ctx, "mdm")
		if err != nil {
			return a, err
		}
		for _, t := range targets {
			switch {
			case t.Device == nil:
			case t.Device.AgentID != "":
				a.Explicit = append(a.Explicit, t.Device.AgentID)
			case scope != nil:
				return a, httpError{http.StatusForbidden, mdmDeviceLabel(t.Device) + ": " + mdmUnlinkedOutOfScope}
			case ceiling != nil:
				return a, httpError{http.StatusForbidden, mdmDeviceLabel(t.Device) + ": this Mac is not linked to a mustra endpoint, so it is outside the mdm action group"}
			default:
				// In no group, but one more Mac to an approval policy that
				// counts them.
				a.Explicit = append(a.Explicit, t.UDID)
			}
		}
		return a, nil
	}
}

// mdmJudgeUpdate works out what the request means for one Mac. act carries
// it out, and is nil when the Mac is left out.
func (s *Server) mdmJudgeUpdate(ctx context.Context, req mdmUpdatesRequest, t mdmBulkTarget, versions mdmVersionList) (m mdmUpdateMac, act func(context.Context) error, err error) {
	m = mdmUpdateMac{UDID: t.UDID, DeviceName: t.UDID, State: mdmMacLeftOut}
	if t.Device == nil {
		m.Reason = "no such device"
		return m, nil, nil
	}
	dev, err := s.store.GetMDMDevice(ctx, t.UDID)
	if err != nil {
		return m, nil, err
	}
	if dev == nil {
		m.Reason = "no such device"
		return m, nil, nil
	}
	m.AgentID, m.DeviceName, m.SerialNumber, m.OSVersion = dev.AgentID, dev.DeviceName, dev.SerialNumber, dev.OSVersion
	if !dev.Enrolled {
		m.Reason = "this Mac is not enrolled"
		return m, nil, nil
	}
	inForce := func(u *store.MDMOSUpdate) {
		m.InForce = &mdmInForce{TargetVersion: u.TargetVersion, Deadline: u.Deadline, RequestedBy: u.RequestedBy, RequestedAt: u.CreatedAt}
	}
	switch req.Action {
	case mdmSetDeadline:
		u := req.Update.update()
		c, err := s.mdmCheckDeclare(ctx, dev, u, req.Update.AllowUnlisted, versions)
		m.clock(c.zone, u.Deadline)
		m.Availability = c.offer
		open := c.before != nil && !c.before.Declared().InstalledOn(dev.OSVersion, dev.BuildVersion, dev.DDMStatus.SupplementalBuild)
		if open {
			inForce(c.before)
		}
		if asks := req.policy; asks != nil {
			c.policy = asks.policy
			if (c.before == nil && asks.before != "") || (c.before != nil && c.before.ID != asks.before) {
				m.Reason = store.ErrMDMDeadlineChanged.Error()
				return m, nil, nil
			}
		}
		var refused httpError
		switch {
		case errors.As(err, &refused):
			m.Reason = refused.msg
			return m, nil, nil
		case err != nil:
			return m, nil, err
		case open && c.before.TargetVersion == u.Version && c.before.TargetBuild == u.Build && c.before.Deadline == u.Deadline && c.before.DetailsURL == u.DetailsURL:
			m.Reason = "it has this deadline already"
			return m, nil, nil
		case open && !req.Replace:
			m.Reason = "another deadline is in force: " + mdmDeadlineText(c.before.Declared())
			return m, nil, nil
		}
		act = func(ctx context.Context) error { _, err := s.mdmDeclare(ctx, dev, u, c); return err }
	case mdmWithdrawDeadline:
		cur, err := s.store.CurrentMDMOSUpdate(ctx, dev.UDID)
		if err != nil {
			return m, nil, err
		}
		if cur == nil {
			m.Reason = "no update deadline is set for this Mac"
			return m, nil, nil
		}
		inForce(cur)
		act = func(ctx context.Context) error { _, _, err := s.mdmWithdraw(ctx, dev); return err }
	case mdmSetSettings, mdmClearSettings:
		m.Settings = dev.DDMSettings
		set := req.Settings
		if req.Action == mdmClearSettings {
			set = nil
		}
		if m.Reason, err = s.mdmSettingsRefusal(ctx, dev, set, req.Replace); err != nil || m.Reason != "" {
			return m, nil, err
		}
		act = func(ctx context.Context) error { return s.mdmSetUpdateSettings(ctx, dev, set) }
	}
	m.State = mdmMacReady
	return m, act, nil
}

// clock fills in the Mac's time and when its clock reaches the deadline.
func (m *mdmUpdateMac) clock(zone *time.Location, deadline string) {
	if zone == nil {
		return
	}
	m.TimeZone, m.LocalTime = zone.String(), time.Now().In(zone).Format(mdm.LocalTimeLayout)
	if at, err := time.ParseInLocation(mdm.LocalTimeLayout, deadline, zone); err == nil {
		at = at.UTC()
		m.DeadlineAt = &at
	}
}

// mdmSettingsRefusal says why a Mac's update settings are not changed to
// set (nil: removed), or "".
func (s *Server) mdmSettingsRefusal(ctx context.Context, dev *store.MDMDevice, set *mdm.UpdateSettings, replace bool) (string, error) {
	switch cur := dev.DDMSettings; {
	case set == nil && cur == nil:
		return "no update settings are set for this Mac", nil
	case set == nil:
	case mdm.SettingsSupported(dev.OSVersion, mdmSupervised(dev), dev.DDMStatus) != nil:
		return mdm.SettingsSupported(dev.OSVersion, mdmSupervised(dev), dev.DDMStatus).Error(), nil
	case cur != nil && cur.Same(*set):
		return "it has these settings already", nil
	case cur != nil && !replace:
		return "it has other update settings already", nil
	}
	err := s.mdmDecidedSince(ctx, dev.DDMSettingsAt, "this Mac's update settings were changed after approval was asked for; ask again")
	var refused httpError
	if errors.As(err, &refused) {
		return refused.msg, nil
	}
	return "", err
}

func (s *Server) mdmSetUpdateSettings(ctx context.Context, dev *store.MDMDevice, set *mdm.UpdateSettings) error {
	approvalID, _ := approvalGranted(ctx)
	who := auth.CurrentUser(ctx).Username
	action, what := "mdm.update_settings_set", "Set macOS update settings on "
	if set == nil {
		action, what = "mdm.update_settings_removed", "Remove the macOS update settings on "
	}
	if err := s.auditStrict(ctx, auditEvent{Action: action, Actor: who, Target: what + mdmDeviceLabel(dev), AgentID: dev.AgentID, Severity: "notice",
		Detail: map[string]any{"udid": dev.UDID, "serial": dev.SerialNumber, "settings": set, "replaces": dev.DDMSettings, "approval_id": approvalID}}); err != nil {
		return errors.New("the change could not be recorded in the audit log, so it was not made")
	}
	if err := s.store.SetMDMUpdateSettings(ctx, dev.UDID, set, who); err != nil {
		return err
	}
	if _, err := s.mdmQueueSync(ctx, dev, who, approvalID); err != nil {
		return fmt.Errorf("the change is made, but the Mac could not be told to fetch it: %w", err)
	}
	return nil
}

// mdmMacsNotEnrolled lists the Macs of computer groups that are not
// enrolled, which targeting leaves out, so that a preview can say so.
func (s *Server) mdmMacsNotEnrolled(ctx context.Context, groupIDs []string) ([]mdmUpdateMac, error) {
	members, err := s.agentsInGroups(ctx, groupIDs)
	if err != nil {
		return nil, err
	}
	devs, err := s.store.ListMDMDevices(ctx, "")
	if err != nil {
		return nil, err
	}
	enrolled := map[string]bool{}
	for _, d := range devs {
		if d.Enrolled {
			enrolled[d.AgentID] = true
		}
	}
	agents, err := s.store.ListAgents(ctx, s.staleAfter())
	if err != nil {
		return nil, err
	}
	var out []mdmUpdateMac
	for _, a := range agents {
		if a.OS == "darwin" && a.Managed && members[a.AgentID] && !enrolled[a.AgentID] {
			out = append(out, mdmUpdateMac{AgentID: a.AgentID, DeviceName: a.Hostname, OSVersion: a.PlatformVersion,
				State: mdmMacLeftOut, Reason: "not enrolled in Apple MDM"})
		}
	}
	slices.SortFunc(out, func(a, b mdmUpdateMac) int { return strings.Compare(a.DeviceName, b.DeviceName) })
	return out, nil
}

// mdmUpdatesOff refuses what cannot reach a Mac while Apple MDM is off.
// Taking something back is let through, to be fetched when it is on again.
func (s *Server) mdmUpdatesOff(ctx context.Context, req mdmUpdatesRequest) bool {
	return (req.Action == mdmSetDeadline || req.Action == mdmSetSettings) && s.mdmActiveConfig(ctx) == nil
}

// POST /api/mdm/os-updates/preview
func (s *Server) handlePreviewMDMOSUpdates(w http.ResponseWriter, r *http.Request) {
	var req mdmUpdatesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.Action == "" {
		http.Error(w, "action is required", http.StatusBadRequest)
		return
	}
	if err := req.validate(true); err != nil {
		writeHTTPError(w, err)
		return
	}
	ctx := r.Context()
	if s.mdmUpdatesOff(ctx, req) {
		http.Error(w, "Apple MDM is off", http.StatusConflict)
		return
	}
	targets, err := s.mdmTargets(ctx, req.UDIDs, req.GroupID)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	versions := s.mdmVersions(ctx)
	out := mdmUpdatesResponse{Macs: make([]mdmUpdateMac, 0, len(targets))}
	if req.Action == mdmSetDeadline {
		out.VersionsCheckedAt = versions.FetchedAt
	}
	for _, t := range targets {
		m, _, err := s.mdmJudgeUpdate(ctx, req, t, versions)
		if err != nil {
			writeHTTPError(w, err)
			return
		}
		out.add(m)
	}
	if g := strings.TrimSpace(req.GroupID); g != "" {
		rest, err := s.mdmMacsNotEnrolled(ctx, []string{g})
		if err != nil {
			writeHTTPError(w, err)
			return
		}
		for _, m := range rest {
			out.add(m)
		}
	}
	out.Message = fmt.Sprintf("%d of %d Mac(s) would be changed, %d left out. Nothing has been sent.", out.Ready, len(out.Macs), out.LeftOut)
	writeJSONResponse(w, out)
}

// POST /api/mdm/os-updates
func (s *Server) handleMDMOSUpdates(w http.ResponseWriter, r *http.Request) {
	var req mdmUpdatesRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.Action == "" {
		http.Error(w, "action is required", http.StatusBadRequest)
		return
	}
	if err := req.validate(false); err != nil {
		writeHTTPError(w, err)
		return
	}
	// The caller leaving must not stop the request halfway through a group.
	ctx := context.WithoutCancel(r.Context())
	if s.mdmUpdatesOff(ctx, req) {
		http.Error(w, "Apple MDM is off", http.StatusConflict)
		return
	}
	targets, err := s.mdmTargets(ctx, req.UDIDs, "")
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	versions := s.mdmVersions(ctx)
	out := mdmUpdatesResponse{Macs: make([]mdmUpdateMac, 0, len(targets))}
	if req.Action == mdmSetDeadline {
		out.VersionsCheckedAt = versions.FetchedAt
	}
	var wake []string
	notDone := map[string]string{}
	for _, t := range targets {
		// Each Mac is judged again: hours may have passed since the preview.
		m, act, err := s.mdmJudgeUpdate(ctx, req, t, versions)
		if err == nil && act != nil {
			if err = act(ctx); err == nil {
				m.State = mdmMacDone
			}
		}
		if err != nil {
			m.State, m.Reason = mdmMacFailed, err.Error()
		}
		if m.State == mdmMacDone {
			wake = append(wake, m.UDID)
		} else {
			notDone[m.DeviceName+" "+m.UDID] = m.Reason
		}
		out.add(m)
	}
	go s.mdmPushAll(ctx, wake)
	out.Message = fmt.Sprintf("Done for %d of %d Mac(s), %d left out, %d failed.", out.Done, len(out.Macs), out.LeftOut, out.Failed)
	approvalID, replaying := approvalGranted(ctx)
	// Each Mac changed has its own entry; this one keeps the rest, which
	// after an approval nobody is looking at.
	s.audit(ctx, auditEvent{Action: "mdm.os_updates", Actor: auth.CurrentUser(ctx).Username, Target: out.Message,
		Detail: map[string]any{"action": req.Action, "macs": len(out.Macs), "done": out.Done, "not_done": notDone, "approval_id": approvalID}})
	if replaying && out.Done == 0 {
		// So that the approval reads as failed.
		http.Error(w, out.Message+" "+out.Macs[0].DeviceName+": "+out.Macs[0].Reason, http.StatusConflict)
		return
	}
	writeJSONResponse(w, out)
}
