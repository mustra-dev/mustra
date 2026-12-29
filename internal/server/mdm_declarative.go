package server

// Declarative management of a Mac: having it install a macOS version by a
// deadline, the only way left from macOS 27 on. Several Macs at once, and
// their update settings, are mdm_os_updates.go. The console's half asks for
// an update and takes it back; the device's half answers the Mac's
// DeclarativeManagement check-ins and takes in its status reports. The
// declarations themselves are internal/mdm/declarative.go.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

const (
	mdmDeclareRoute  = "PUT /api/mdm/devices/{id}/os-update"
	mdmWithdrawRoute = "DELETE /api/mdm/devices/{id}/os-update"

	// mdmDeadlineNotice is the least warning a deadline gives. Once it has
	// passed macOS restarts the Mac without asking, so one that has passed
	// already, also because an approval took a day, is refused.
	mdmDeadlineNotice = time.Hour
	mdmDeadlineMax    = 90 * 24 * time.Hour
	// mdmFurthestZone is the clock furthest ahead of UTC (Kiribati).
	mdmFurthestZone = 14 * time.Hour
	// mdmResync spaces the reminders to a Mac that has not fetched a change.
	mdmResync = 4 * time.Hour
)

// Where a Mac stands with declarative management.
const (
	ddmUnsupported = "unsupported"
	ddmOff         = "off"
	ddmWaiting     = "waiting"
	ddmFailed      = "failed"
	ddmOn          = "on"
)

// mdmDeclarativeView is declarative management on one Mac.
type mdmDeclarativeView struct {
	// State is unsupported (this Mac cannot be given an update deadline;
	// Reason says why), off (it was never turned on), waiting (the Mac has
	// not answered yet), failed (the Mac refused; Reason says why) or on.
	State  string     `json:"state"`
	Reason string     `json:"reason,omitempty"`
	Since  *time.Time `json:"since,omitempty"`
	// ReportedAt is when the Mac last sent a status report.
	ReportedAt *time.Time `json:"reported_at,omitempty"`
	// Fetched says whether the Mac has fetched what is declared now. Until
	// it has, it goes by what it fetched before.
	Fetched bool `json:"fetched"`
	// Declared is the update in force; absent when there is none.
	Declared *mdmDeclaredView `json:"declared,omitempty"`
	// Pending is the update the Mac says it is about to install, whoever
	// asked for it.
	Pending *mdmPendingView `json:"pending,omitempty"`
	// Versions are macOS versions known to be on offer to this Mac, newest
	// first: from its own list, from its mustra agent, and from Apple's list
	// as of VersionsCheckedAt. That is absent when there is no recent list;
	// VersionsError then says why the last fetch failed, if it did.
	Versions          []string   `json:"versions"`
	VersionsCheckedAt *time.Time `json:"versions_checked_at,omitempty"`
	VersionsError     string     `json:"versions_error,omitempty"`
	// Settings are the software update settings the Mac is told; absent when
	// there are none. SettingsUnsupported says why it takes none.
	Settings            *mdmSettingsView `json:"settings,omitempty"`
	SettingsUnsupported string           `json:"settings_unsupported,omitempty"`
	// EarliestDeadline is the soonest deadline accepted, in the Mac's local
	// time. TimeZone is that zone as the Mac's agent reports it; when it is
	// absent, the deadline must still be ahead in every time zone.
	EarliestDeadline string `json:"earliest_deadline"`
	TimeZone         string `json:"time_zone,omitempty"`
}

// mdmDeclaredView is the update a Mac is told to install.
type mdmDeclaredView struct {
	ID            string `json:"id"`
	TargetVersion string `json:"target_version"`
	TargetBuild   string `json:"target_build,omitempty"`
	// Deadline is the Mac's local time.
	Deadline    string    `json:"deadline"`
	DetailsURL  string    `json:"details_url,omitempty"`
	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
	// PolicyID is the update policy that set it; absent when a person did.
	PolicyID string `json:"policy_id,omitempty"`
	// Acceptance is unknown (the Mac has not said), accepted, inactive (the
	// Mac has it but it is not in force) or rejected; Reason is the Mac's.
	Acceptance string `json:"acceptance"`
	Reason     string `json:"reason,omitempty"`
	// Availability says whether Apple offers the version to this Mac now:
	// offered, not_offered (the Mac keeps the deadline and does not install
	// it), unknown_model (the Mac has not said which model it is) or
	// unchecked (there is no recent list). Absent once it is installed.
	Availability string `json:"availability,omitempty"`
}

// mdmSettingsView is the software update settings a Mac is told.
type mdmSettingsView struct {
	mdm.UpdateSettings
	SetBy string     `json:"set_by"`
	SetAt *time.Time `json:"set_at"`
	// Acceptance and Reason are as for an update.
	Acceptance string `json:"acceptance"`
	Reason     string `json:"reason,omitempty"`
}

// mdmPendingView is a pending update as the Mac reports it.
type mdmPendingView struct {
	Version string `json:"version"`
	Build   string `json:"build,omitempty"`
	// Deadline is the Mac's local time, when the update is enforced.
	Deadline string `json:"deadline,omitempty"`
	// InstallState is none, downloading, prepared, installing or failed.
	InstallState string `json:"install_state,omitempty"`
}

func mdmSupervised(dev *store.MDMDevice) *bool {
	var info struct{ IsSupervised *bool }
	_ = json.Unmarshal(dev.DeviceInfo, &info)
	return info.IsSupervised
}

func mdmDeclarativeSupported(dev *store.MDMDevice) error {
	return mdm.DeclarativeSupported(dev.OSVersion, mdmSupervised(dev), dev.DDMStatus)
}

// mdmDeclarativeView describes declarative management on a Mac, and the
// updates it was told to install as rows of the update history.
func (s *Server) mdmDeclarativeView(ctx context.Context, dev *store.MDMDevice, available []mdm.AvailableUpdate) (mdmDeclarativeView, []mdmUpdateRequest, error) {
	v := mdmDeclarativeView{State: ddmOff, Since: dev.DDMOnAt, ReportedAt: dev.DDMStatusAt, Versions: []string{}}
	updates, err := s.store.ListMDMOSUpdates(ctx, dev.UDID)
	if err != nil {
		return v, nil, err
	}
	last, err := s.store.LatestMDMCommand(ctx, dev.UDID, mdm.CmdDeclarativeManagement)
	if err != nil {
		return v, nil, err
	}
	refused := ""
	switch {
	case dev.DDMOnAt != nil:
		v.State = ddmOn
	case last != nil && mdm.Pending(last.State):
		v.State = ddmWaiting
	case last != nil && (last.State == mdm.StateError || last.State == mdm.StateFormatError):
		if refused = mdm.ErrorChainText(last.ErrorChain); refused == "" {
			refused = "no reason given"
		}
		v.State, v.Reason = ddmFailed, refused
	}
	if err := mdmDeclarativeSupported(dev); err != nil {
		v.State, v.Reason = ddmUnsupported, err.Error()
	}

	var current *mdm.DeclaredUpdate
	if len(updates) > 0 && updates[0].EndedAt == nil {
		d := updates[0].Declared()
		current = &d
	}
	v.Fetched = dev.DDMFetchedToken == mdm.Declarations(current, dev.DDMSettings).Token()
	versions := s.mdmVersions(ctx)
	v.VersionsCheckedAt, v.VersionsError = versions.FetchedAt, versions.Error
	if set := dev.DDMSettings; set != nil {
		v.Settings = &mdmSettingsView{UpdateSettings: *set, SetBy: dev.DDMSettingsBy, SetAt: dev.DDMSettingsAt}
		v.Settings.Acceptance, v.Settings.Reason = set.Acceptance(dev.DDMStatus)
	}
	if err := mdm.SettingsSupported(dev.OSVersion, mdmSupervised(dev), dev.DDMStatus); err != nil {
		v.SettingsUnsupported = err.Error()
	}
	reports := mdm.DeclaredReports{OSVersion: dev.OSVersion, Build: dev.BuildVersion, Status: dev.DDMStatus, TurnedOn: dev.DDMOnAt != nil, Refused: refused}
	rows := make([]mdmUpdateRequest, 0, len(updates))
	for i := range updates {
		u := &updates[i]
		row := mdmUpdateRequest{DeclarationID: u.ID, Name: "macOS " + u.TargetVersion, Version: u.TargetVersion, InstallAction: mdmActionDeadline,
			Deadline: u.Deadline, RequestedBy: u.RequestedBy, RequestedAt: u.CreatedAt}
		if u.EndedAt != nil {
			row.UpdateProgress = mdm.UpdateProgress{State: u.Outcome}
			// Only the newest change can be one the Mac does not know of.
			if i == 0 && u.Outcome == mdm.UpdateWithdrawn && dev.Enrolled && dev.DDMFetchedToken != "" && !v.Fetched {
				row.Detail = "the Mac has not fetched the change yet and may still install it"
			}
		} else {
			row.UpdateProgress = mdm.DeclaredProgress(*current, reports)
			d := mdmDeclaredView{ID: u.ID, TargetVersion: u.TargetVersion, TargetBuild: u.TargetBuild, Deadline: u.Deadline, DetailsURL: u.DetailsURL,
				RequestedBy: u.RequestedBy, RequestedAt: u.CreatedAt, PolicyID: u.PolicyID}
			d.Acceptance, d.Reason = current.Acceptance(dev.DDMStatus)
			if row.State != mdm.UpdateInstalled {
				d.Availability = versions.check(*current, dev)
			}
			v.Declared = &d
		}
		rows = append(rows, row)
	}
	if st := dev.DDMStatus; st.PendingVersion != "" {
		v.Pending = &mdmPendingView{Version: st.PendingVersion, Build: st.PendingBuild, Deadline: st.PendingDeadline, InstallState: st.InstallState}
	}

	for _, u := range available {
		if u.MacOS {
			v.Versions = append(v.Versions, u.Version)
		}
	}
	var zone *time.Location
	if dev.AgentID != "" {
		if rec, err := s.store.GetSensorData(ctx, dev.AgentID, "patches"); err == nil && rec != nil {
			var pending []proto.PatchInfo
			_ = json.Unmarshal(rec.Data, &pending)
			for _, p := range pending {
				if strings.HasPrefix(p.Name, "macOS") {
					v.Versions = append(v.Versions, p.NewVersion)
				}
			}
		}
		if zone, err = s.mdmZone(ctx, dev); err != nil {
			return v, nil, err
		}
	}
	v.Versions = append(v.Versions, versions.Versions.For(mdmModelID(dev.DDMStatus, dev.DeviceInfo), time.Now())...)
	v.Versions = slices.DeleteFunc(v.Versions, func(ver string) bool {
		return ver == "" || !mdm.VersionNewer(ver, dev.OSVersion) || versions.check(mdm.DeclaredUpdate{Version: ver}, dev) == mdm.OfferNo
	})
	v.Versions = mdm.SortVersions(v.Versions)
	earliest, _ := mdmDeadlineRange(zone, time.Now())
	v.EarliestDeadline = earliest.Add(time.Minute).Truncate(time.Minute).Format(mdm.LocalTimeLayout)
	if zone != nil {
		v.TimeZone = zone.String()
	}
	return v, rows, nil
}

// mdmZone is the Mac's time zone as its mustra agent reports it, or nil.
func (s *Server) mdmZone(ctx context.Context, dev *store.MDMDevice) (*time.Location, error) {
	if dev.AgentID == "" {
		return nil, nil
	}
	z, err := s.store.GetAgentZone(ctx, dev.AgentID)
	if err != nil {
		return nil, err
	}
	if z.Timezone != "" {
		if loc, err := time.LoadLocation(z.Timezone); err == nil {
			return loc, nil
		}
	}
	if off := z.UTCOffsetSeconds; off != nil && *off >= -14*3600 && *off <= 14*3600 {
		return time.FixedZone(fmt.Sprintf("UTC%+d:%02d", *off/3600, max(*off, -*off)%3600/60), *off), nil
	}
	return nil, nil
}

// mdmDeadlineRange is the first and last deadline accepted, as the Mac's
// clock shows them. Without its zone, the first is one that no Mac anywhere
// has reached.
func mdmDeadlineRange(zone *time.Location, now time.Time) (first, last time.Time) {
	wall := now.UTC().Add(mdmFurthestZone)
	if zone != nil {
		_, off := now.In(zone).Zone()
		wall = now.UTC().Add(time.Duration(off) * time.Second)
	}
	return wall.Add(mdmDeadlineNotice), wall.Add(mdmDeadlineMax)
}

func mdmCheckDeadline(deadline string, zone *time.Location, now time.Time) error {
	at, err := time.Parse(mdm.LocalTimeLayout, deadline)
	if err != nil {
		return errors.New("deadline must be a local date and time such as 2027-01-15T18:00:00")
	}
	first, last := mdmDeadlineRange(zone, now)
	if at.Before(first) {
		msg := "the deadline must be at least an hour ahead on the Mac's clock: " + first.Format("2006-01-02 15:04") + " or later"
		if zone == nil {
			msg += ", because mustra does not know the Mac's time zone"
		}
		return errors.New(msg)
	}
	if at.After(last) {
		return errors.New("the deadline must be within 90 days")
	}
	return nil
}

// --- the console's half -----------------------------------------------------

// mdmOSUpdateRequest is the body of PUT /api/mdm/devices/{id}/os-update.
type mdmOSUpdateRequest struct {
	// TargetVersion is the macOS version to install, as Apple writes it with
	// its minor number: 27.0 or 27.1.2. It must be newer than the Mac's.
	TargetVersion string `json:"target_version" api:"required"`
	// TargetBuild names one build of it. Apple means it for testing.
	TargetBuild string `json:"target_build,omitempty"`
	// Deadline is when macOS installs it whether or not the person agreed,
	// restarting the Mac and closing what is open: the Mac's local time
	// without a zone, such as 2027-01-15T18:00:00, at least an hour and at
	// most 90 days ahead.
	Deadline string `json:"deadline" api:"required"`
	// DetailsURL is an https page the person can open to read why.
	DetailsURL string `json:"details_url,omitempty"`
	// AllowUnlisted sets the deadline even when Apple's list says the version
	// is not offered to the Mac, as for a test version. The Mac installs it
	// only once Apple offers it.
	AllowUnlisted bool `json:"allow_unlisted,omitempty"`
}

func (q mdmOSUpdateRequest) update() mdm.DeclaredUpdate {
	return mdm.DeclaredUpdate{Version: strings.TrimSpace(q.TargetVersion), Build: strings.TrimSpace(q.TargetBuild),
		Deadline: strings.TrimSpace(q.Deadline), DetailsURL: strings.TrimSpace(q.DetailsURL)}
}

func mdmOSUpdateSummary(u mdm.DeclaredUpdate, dev *store.MDMDevice) string {
	return "Install " + mdmDeadlineText(u) + " on " + mdmDeviceLabel(dev)
}

func mdmDeadlineText(u mdm.DeclaredUpdate) string {
	v := u.Version
	if u.Build != "" {
		v += " (" + u.Build + ")"
	}
	return "macOS " + v + " by " + strings.Replace(u.Deadline, "T", " ", 1) + " local time"
}

// resolveMDMOSUpdate is resolveMDMDevice, saying what is asked for so that
// an approver sees the version and the deadline.
func resolveMDMOSUpdate(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	a, err := resolveMDMDevice(s, r, body)
	if err != nil {
		return a, err
	}
	var req mdmOSUpdateRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return a, httpError{http.StatusBadRequest, "invalid JSON body"}
	}
	u := req.update()
	if err := u.Validate(); err != nil {
		return a, httpError{http.StatusBadRequest, err.Error()}
	}
	dev, err := s.store.GetMDMDevice(r.Context(), r.PathValue("id"))
	if err != nil {
		return a, err
	}
	if dev != nil {
		a.Summary = mdmOSUpdateSummary(u, dev)
	}
	return a, nil
}

// resolveMDMWithdraw applies management rights and the mdm action group,
// but no approval policy: taking an update back stops a restart, and one
// waiting for a second person could come too late.
func resolveMDMWithdraw(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	// As a PUT, because resolveMDMDevice exempts DELETE, which there only
	// forgets a record, from the action group of a Mac without an agent.
	put := r.Clone(r.Context())
	put.Method = http.MethodPut
	put.SetPathValue("id", r.PathValue("id"))
	a, err := resolveMDMDevice(s, put, body)
	a.Summary = "Withdraw the macOS update deadline"
	a.ApprovalByCaller = true
	return a, err
}

// mdmOSUpdateResponse is what declaring or withdrawing an update answers.
type mdmOSUpdateResponse struct {
	Message string `json:"message"`
	// Command is what has the Mac fetch the change; absent when withdrawing
	// from a Mac that was never told.
	Command *store.MDMCommand `json:"command,omitempty"`
}

// PUT /api/mdm/devices/{id}/os-update
func (s *Server) handleDeclareMDMOSUpdate(w http.ResponseWriter, r *http.Request) {
	var req mdmOSUpdateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.TargetVersion == "" || req.Deadline == "" {
		http.Error(w, "target_version and deadline are required", http.StatusBadRequest)
		return
	}
	u := req.update()
	if err := u.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	if s.mdmActiveConfig(ctx) == nil {
		http.Error(w, "Apple MDM is off", http.StatusConflict)
		return
	}
	dev, err := s.store.GetMDMDevice(ctx, r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if dev == nil {
		http.Error(w, "no such device", http.StatusNotFound)
		return
	}
	c, err := s.mdmCheckDeclare(ctx, dev, u, req.AllowUnlisted, s.mdmVersions(ctx))
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	cmd, err := s.mdmDeclare(ctx, dev, u, c)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	go s.mdmPush(context.WithoutCancel(ctx), dev.UDID)
	writeJSONResponse(w, mdmOSUpdateResponse{Command: cmd, Message: strings.TrimSpace("Set. The Mac has been asked to fetch it; its answer appears here. " + mdmOfferNote[c.offer])})
}

// mdmOfferNote says what the check against Apple's list left open.
var mdmOfferNote = map[string]string{
	mdm.OfferUnchecked:    "The version was not checked: mustra has no recent list of what Apple offers.",
	mdm.OfferUnknownModel: "Apple offers this version, but the Mac has not said which model it is, so mustra cannot tell whether that includes this Mac.",
	mdm.OfferNo:           "Apple does not offer this version to this Mac now, so the Mac will not install it unless Apple does.",
}

// mdmDeclareCheck is what checking a deadline for one Mac found.
type mdmDeclareCheck struct {
	before *store.MDMOSUpdate // the one in force, or nil
	zone   *time.Location     // nil when not known
	offer  string             // mdm.OfferYes and so on
	// policy is the update policy that sets it, nil for a person.
	policy *store.MDMUpdatePolicy
}

// mdmCheckDeclare says whether a Mac can be given this deadline. A refusal
// is an httpError.
func (s *Server) mdmCheckDeclare(ctx context.Context, dev *store.MDMDevice, u mdm.DeclaredUpdate, allowUnlisted bool, versions mdmVersionList) (c mdmDeclareCheck, err error) {
	if !dev.Enrolled {
		return c, httpError{http.StatusConflict, "this Mac is not enrolled"}
	}
	if c.zone, err = s.mdmZone(ctx, dev); err != nil {
		return c, err
	}
	if c.before, err = s.store.CurrentMDMOSUpdate(ctx, dev.UDID); err != nil {
		return c, err
	}
	c.offer = versions.check(u, dev)
	if err := mdmDeclarativeSupported(dev); err != nil {
		return c, httpError{http.StatusConflict, err.Error()}
	}
	if u.InstalledOn(dev.OSVersion, dev.BuildVersion, dev.DDMStatus.SupplementalBuild) {
		return c, httpError{http.StatusConflict, "this Mac already runs macOS " + dev.OSVersion + "; a deadline installs a newer version only"}
	}
	if err := mdmCheckDeadline(u.Deadline, c.zone, time.Now()); err != nil {
		return c, httpError{http.StatusBadRequest, err.Error()}
	}
	if c.offer == mdm.OfferNo && !allowUnlisted {
		return c, httpError{http.StatusConflict, "Apple does not offer macOS " + u.Version + " to this Mac, so it would never be installed"}
	}
	if c.before != nil {
		if err := s.mdmDecidedSince(ctx, &c.before.CreatedAt, "another update was set for this Mac after approval was asked for; ask again"); err != nil {
			return c, err
		}
	}
	return c, nil
}

// mdmDecidedSince refuses to replay an approval over something set after it
// was asked for: whoever approved did not agree to undo a later decision.
func (s *Server) mdmDecidedSince(ctx context.Context, setAt *time.Time, refusal string) error {
	id, replaying := approvalGranted(ctx)
	if !replaying || setAt == nil {
		return nil
	}
	ar, err := s.store.GetApprovalRequest(ctx, id)
	if err != nil {
		return err
	}
	if ar == nil || setAt.After(ar.RequestedAt) {
		return httpError{http.StatusConflict, refusal}
	}
	return nil
}

// mdmDeclare sets a deadline that mdmCheckDeclare let through and queues
// what has the Mac fetch it. The caller wakes the Mac.
func (s *Server) mdmDeclare(ctx context.Context, dev *store.MDMDevice, u mdm.DeclaredUpdate, c mdmDeclareCheck) (*store.MDMCommand, error) {
	approvalID, _ := approvalGranted(ctx)
	who := auth.CurrentUser(ctx).Username
	rec := store.MDMOSUpdate{ID: idgen.New("mdmu-"), UDID: dev.UDID, TargetVersion: u.Version, TargetBuild: u.Build, Deadline: u.Deadline,
		DetailsURL: u.DetailsURL, RequestedBy: who, ApprovalID: approvalID}
	if p := c.policy; p != nil {
		who, approvalID = mdmPolicyActor(p.Name), p.ApprovalID
		rec.RequestedBy, rec.ApprovalID, rec.PolicyID, rec.PolicyTerms = who, approvalID, p.ID, p.Terms()
	}
	detail := map[string]any{"udid": dev.UDID, "serial": dev.SerialNumber, "update": rec.ID, "target_version": u.Version, "target_build": u.Build,
		"deadline": u.Deadline, "details_url": u.DetailsURL, "from_version": dev.OSVersion, "approval_id": approvalID, "apple_offers": c.offer}
	if c.policy != nil {
		detail["policy"], detail["policy_id"], detail["author"] = c.policy.Name, c.policy.ID, c.policy.UpdatedBy
	}
	replaces := ""
	if c.before != nil {
		replaces = c.before.ID
		detail["replaces"] = c.before.TargetVersion + " by " + c.before.Deadline
	}
	// Recorded first, like a command: an update nobody can trace must not
	// restart a Mac.
	if err := s.auditStrict(ctx, auditEvent{Action: "mdm.os_update_declared", Actor: who, Target: mdmOSUpdateSummary(u, dev), AgentID: dev.AgentID,
		Severity: "notice", Detail: detail}); err != nil {
		return nil, httpError{http.StatusServiceUnavailable, "the update could not be recorded in the audit log, so it was not set"}
	}
	if err := s.store.DeclareMDMOSUpdate(ctx, rec, replaces); err != nil {
		if errors.Is(err, store.ErrMDMDeadlineChanged) {
			return nil, httpError{http.StatusConflict, err.Error()}
		}
		return nil, err
	}
	cmd, err := s.mdmQueueSync(ctx, dev, who, approvalID)
	if err != nil {
		return nil, fmt.Errorf("the update is set, but the Mac could not be told to fetch it: %w", err)
	}
	return cmd, nil
}

// DELETE /api/mdm/devices/{id}/os-update
func (s *Server) handleWithdrawMDMOSUpdate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	dev, err := s.store.GetMDMDevice(ctx, r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if dev == nil {
		http.Error(w, "no such device", http.StatusNotFound)
		return
	}
	cur, cmd, err := s.mdmWithdraw(ctx, dev)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	note := ""
	if cur.PolicyID != "" {
		note = " No update policy sets macOS " + cur.TargetVersion + " on this Mac again."
	}
	if cmd == nil {
		writeJSONResponse(w, mdmOSUpdateResponse{Message: "Withdrawn." + note})
		return
	}
	go s.mdmPush(context.WithoutCancel(ctx), dev.UDID)
	writeJSONResponse(w, mdmOSUpdateResponse{Command: cmd, Message: "Withdrawn. Until the Mac has fetched the change it may still install the update." + note})
}

// mdmWithdraw takes back a Mac's deadline, whoever set it, and says which
// that was. See mdmTakeBack.
func (s *Server) mdmWithdraw(ctx context.Context, dev *store.MDMDevice) (*store.MDMOSUpdate, *store.MDMCommand, error) {
	cur, err := s.store.CurrentMDMOSUpdate(ctx, dev.UDID)
	if err != nil {
		return nil, nil, err
	}
	if cur == nil {
		return nil, nil, errMDMNoDeadline
	}
	cmd, err := s.mdmTakeBack(ctx, dev, cur, auth.CurrentUser(ctx).Username, "")
	return cur, cmd, err
}

var errMDMNoDeadline = httpError{http.StatusNotFound, "no update deadline is set for this Mac"}

// mdmTakeBack withdraws this very update and queues what has the Mac fetch
// the change, or nothing when the Mac has left. The caller wakes the Mac.
// policyReason is why the update policy that set it does so, "" for a person.
func (s *Server) mdmTakeBack(ctx context.Context, dev *store.MDMDevice, cur *store.MDMOSUpdate, who, policyReason string) (*store.MDMCommand, error) {
	ok, err := s.store.WithdrawMDMOSUpdate(ctx, dev.UDID, cur.ID, who, policyReason != "")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errMDMNoDeadline
	}
	detail := map[string]any{"udid": dev.UDID, "serial": dev.SerialNumber, "update": cur.ID, "target_version": cur.TargetVersion, "deadline": cur.Deadline}
	if cur.PolicyID != "" {
		detail["policy_id"], detail["set_by"] = cur.PolicyID, cur.RequestedBy
	}
	if policyReason != "" {
		detail["reason"] = policyReason
	}
	s.audit(ctx, auditEvent{Action: "mdm.os_update_withdrawn", Actor: who, Target: mdmOSUpdateSummary(cur.Declared(), dev), AgentID: dev.AgentID,
		Severity: "notice", Detail: detail})
	if !dev.Enrolled {
		return nil, nil
	}
	cmd, err := s.mdmQueueSync(ctx, dev, who, "")
	if err != nil {
		return nil, fmt.Errorf("withdrawn here, but the Mac could not be told to fetch the change and may still install it: %w", err)
	}
	return cmd, nil
}

// mdmQueueSync queues what has the Mac fetch its declarations, turning
// declarative management on if it is not yet. One not delivered yet serves:
// the Mac asks what is declared only once it has it.
func (s *Server) mdmQueueSync(ctx context.Context, dev *store.MDMDevice, by, approvalID string) (*store.MDMCommand, error) {
	cmd, err := s.store.LatestMDMCommand(ctx, dev.UDID, mdm.CmdDeclarativeManagement)
	if err != nil {
		return nil, err
	}
	if cmd == nil || cmd.State != mdm.StateQueued && cmd.State != mdm.StateNotNow {
		if cmd, err = s.mdmEnqueue(ctx, dev, mdm.CmdDeclarativeManagement, mdm.CommandParams{}, "", by, approvalID); err != nil {
			return nil, err
		}
	}
	return cmd, nil
}

// mdmResyncDeclarations reminds Macs that have not fetched a change, a
// withdrawn update above all.
func (s *Server) mdmResyncDeclarations(ctx context.Context) {
	udids, err := s.store.MDMDevicesToSync(ctx, time.Now().Add(-mdmResync))
	if err != nil {
		s.logger.Warn("apple mdm: looking for Macs with old declarations failed", "error", err)
		return
	}
	for _, udid := range udids {
		if _, err := s.mdmQueueSync(ctx, &store.MDMDevice{UDID: udid}, mdmDeviceActor, ""); err != nil {
			s.logger.Warn("apple mdm: asking for a synchronization failed", "udid", udid, "error", err)
			continue
		}
		go s.mdmPush(context.WithoutCancel(ctx), udid)
	}
}

// --- the device's half ------------------------------------------------------

func (s *Server) mdmCheckinDeclarative(w http.ResponseWriter, r *http.Request, ident *store.MDMIdentity, msg *mdm.CheckinMessage) {
	ctx := r.Context()
	dev, err := s.mdmDeviceFor(ctx, ident, msg.UDID)
	if err != nil || dev == nil || !dev.Enrolled {
		s.mdmRefuse(w, r, msg.UDID, firstErr(err, errors.New("the device is not enrolled")))
		return
	}
	unavailable := func(err error) {
		s.logger.Error("apple mdm: a declarative management request failed", "udid", dev.UDID, "endpoint", msg.Endpoint, "error", err)
		http.Error(w, "try again later", http.StatusServiceUnavailable)
	}
	if err := s.store.SetMDMDeclarativeOn(ctx, dev.UDID); err != nil {
		unavailable(err)
		return
	}
	name, kind, identifier, err := mdm.SplitEndpoint(msg.Endpoint)
	if err != nil {
		http.Error(w, "malformed check-in", http.StatusBadRequest)
		return
	}
	if name == mdm.EndpointStatus {
		err := s.store.TakeMDMStatusReport(ctx, dev.UDID, msg.Data)
		if errors.Is(err, store.ErrBadStatusReport) {
			s.logger.Warn("apple mdm: malformed status report", "udid", dev.UDID, "error", err)
			http.Error(w, "malformed status report", http.StatusBadRequest)
			return
		}
		if err != nil {
			unavailable(err)
			return
		}
		s.mdmNoteOSUpdate(ctx, dev.UDID)
		w.WriteHeader(http.StatusOK)
		return
	}
	cur, err := s.store.CurrentMDMOSUpdate(ctx, dev.UDID)
	if err != nil {
		unavailable(err)
		return
	}
	var declared *mdm.DeclaredUpdate
	if cur != nil {
		d := cur.Declared()
		declared = &d
	}
	set := mdm.Declarations(declared, dev.DDMSettings)
	var body []byte
	switch name {
	case mdm.EndpointTokens:
		body, err = set.TokensResponse(time.Now())
	case mdm.EndpointItems:
		if body, err = set.ItemsResponse(); err == nil {
			err = s.store.SetMDMFetchedToken(ctx, dev.UDID, set.Token(), dev.DDMWantToken)
		}
	default:
		d := set.Find(kind, identifier)
		if d == nil {
			// Apple: 404 makes the Mac remove a declaration it still has.
			http.Error(w, "no such declaration", http.StatusNotFound)
			return
		}
		body, err = json.Marshal(d)
	}
	if err != nil {
		unavailable(err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(body)
}

// mdmNoteOSUpdate puts how a declared update ended on the audit trail, once
// per outcome, after the Mac reported something.
func (s *Server) mdmNoteOSUpdate(ctx context.Context, udid string) {
	cur, err := s.store.CurrentMDMOSUpdate(ctx, udid)
	if err != nil || cur == nil {
		return
	}
	dev, err := s.store.GetMDMDevice(ctx, udid)
	if err != nil || dev == nil {
		return
	}
	p := mdm.DeclaredProgress(cur.Declared(), mdm.DeclaredReports{OSVersion: dev.OSVersion, Build: dev.BuildVersion, Status: dev.DDMStatus, TurnedOn: dev.DDMOnAt != nil})
	if p.State != mdm.UpdateInstalled && p.State != mdm.UpdateFailed {
		return
	}
	if news, err := s.store.NoteMDMOSUpdate(ctx, cur.ID, p.State); err != nil || !news {
		return
	}
	outcome, sev := "ok", "notice"
	if p.State == mdm.UpdateFailed {
		outcome, sev = "failed", "warning"
	}
	s.audit(ctx, auditEvent{Action: "mdm.os_update_result", Actor: mdmDeviceActor, Target: mdmOSUpdateSummary(cur.Declared(), dev), AgentID: dev.AgentID,
		Outcome: outcome, Severity: sev, Detail: map[string]any{"udid": dev.UDID, "update": cur.ID, "state": p.State, "reason": p.Detail,
			"os_version": dev.OSVersion, "requested_by": cur.RequestedBy}})
}
