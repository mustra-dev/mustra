package server

// One Apple MDM command to several Macs: the ones named, or those in a
// computer group. Only commands marked Bulk (internal/mdm) can be sent this
// way; restart, lock, erase and everything else stay one Mac at a time.
// Each Mac gets its own command, audit row and result.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

const (
	// mdmBulkMax bounds one request. Past it the request is refused, not
	// cut: half a group with a profile is worse than none.
	mdmBulkMax = 200
	// mdmPushParallel keeps a large request from opening a burst of pushes.
	mdmPushParallel = 8
)

// mdmBulkRequest is the body of POST /api/mdm/commands.
type mdmBulkRequest struct {
	// RequestType is one of DeviceInformation, SecurityInfo,
	// InstalledApplicationList, ProfileList, InstallProfile, RemoveProfile,
	// ScheduleOSUpdateScan, AvailableOSUpdates and OSUpdateStatus. Every other command is sent to one Mac at a time.
	RequestType string `json:"request_type" api:"required"`
	// UDIDs are the Macs, at most 200. Either these or GroupID.
	UDIDs []string `json:"udids,omitempty"`
	// GroupID sends to the enrolled Macs in a computer group. A group that
	// was deleted or holds no enrolled Mac is refused.
	GroupID string `json:"group_id,omitempty"`
	// ProfileID names a library profile: the one InstallProfile installs,
	// or the one whose identifier RemoveProfile removes.
	ProfileID string `json:"profile_id,omitempty"`
	// Identifier is the PayloadIdentifier RemoveProfile removes, for a
	// profile not in the library.
	Identifier string `json:"identifier,omitempty"`
}

// mdmBulkResult is what happened for one Mac.
type mdmBulkResult struct {
	UDID         string `json:"udid"`
	DeviceName   string `json:"device_name"`
	SerialNumber string `json:"serial_number"`
	Queued       bool   `json:"queued"`
	// CommandUUID is the queued command, in the Mac's command history.
	CommandUUID string `json:"command_uuid,omitempty"`
	// Error says why nothing was queued for this Mac.
	Error string `json:"error,omitempty"`
}

// mdmBulkResponse is what POST /api/mdm/commands answers.
type mdmBulkResponse struct {
	Queued  int             `json:"queued"`
	Failed  int             `json:"failed"`
	Results []mdmBulkResult `json:"results"`
}

// mdmBulkTarget is one Mac of a request; Device is nil for a UDID this
// server does not know.
type mdmBulkTarget struct {
	UDID   string
	Device *store.MDMDevice
}

// mdmBulkTargets checks the request and resolves its Macs.
func (s *Server) mdmBulkTargets(ctx context.Context, req mdmBulkRequest) (mdm.CommandInfo, []mdmBulkTarget, error) {
	info, ok := mdm.LookupCommand(req.RequestType)
	if !ok {
		return info, nil, httpError{http.StatusBadRequest, "unsupported request_type"}
	}
	if !info.Bulk {
		return info, nil, httpError{http.StatusBadRequest, info.Label + " is sent to one Mac at a time"}
	}
	out, err := s.mdmTargets(ctx, req.UDIDs, req.GroupID)
	return info, out, err
}

// mdmTargets resolves the Macs a request names, one by one or as the
// enrolled ones of a computer group. It never answers "all of them":
// naming nobody, a deleted group and a group without an enrolled Mac are
// each refused.
func (s *Server) mdmTargets(ctx context.Context, names []string, groupID string) ([]mdmBulkTarget, error) {
	var udids []string
	seen := map[string]bool{}
	for _, u := range names {
		if u = strings.TrimSpace(u); u != "" && !seen[u] {
			seen[u] = true
			udids = append(udids, u)
		}
	}
	groupID = strings.TrimSpace(groupID)
	if (len(udids) == 0) == (groupID == "") {
		return nil, httpError{http.StatusBadRequest, "name either the Macs (udids) or a computer group (group_id)"}
	}
	devs, err := s.store.ListMDMDevices(ctx, "")
	if err != nil {
		return nil, err
	}
	var out []mdmBulkTarget
	if groupID != "" {
		g, err := s.store.GetComputerGroup(ctx, groupID)
		if err != nil {
			return nil, err
		}
		if g == nil {
			return nil, httpError{http.StatusNotFound, "that computer group no longer exists"}
		}
		members, err := s.agentsInGroups(ctx, []string{groupID})
		if err != nil {
			return nil, err
		}
		for i := range devs {
			if d := &devs[i]; d.Enrolled && d.AgentID != "" && members[d.AgentID] {
				out = append(out, mdmBulkTarget{d.UDID, d})
			}
		}
		if len(out) == 0 {
			return nil, httpError{http.StatusConflict, "no enrolled Mac is in that computer group"}
		}
	} else {
		byUDID := map[string]*store.MDMDevice{}
		for i := range devs {
			byUDID[devs[i].UDID] = &devs[i]
		}
		for _, u := range udids {
			out = append(out, mdmBulkTarget{u, byUDID[u]})
		}
	}
	if len(out) > mdmBulkMax {
		return nil, httpError{http.StatusBadRequest, fmt.Sprintf("%d Macs is more than one request may reach (%d); choose a smaller group", len(out), mdmBulkMax)}
	}
	return out, nil
}

// resolveMDMBulk is the gate's view of a command to several Macs: every
// linked endpoint, named, so one out of reach refuses the request as it
// would on its own.
func resolveMDMBulk(s *Server, r *http.Request, body []byte) (endpointAction, error) {
	var req mdmBulkRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return endpointAction{}, httpError{http.StatusBadRequest, "invalid JSON body"}
	}
	info, targets, err := s.mdmBulkTargets(r.Context(), req)
	if err != nil {
		return endpointAction{}, err
	}
	a := endpointAction{Summary: fmt.Sprintf("Apple MDM: %s on %d Mac(s)", info.Label, len(targets))}
	unlinked := false
	for _, t := range targets {
		switch {
		case t.Device == nil:
		case t.Device.AgentID == "":
			unlinked = true
			// Counted by an approval policy like any other; see resolveMDMDevice.
			a.Explicit = append(a.Explicit, t.UDID)
		default:
			a.Explicit = append(a.Explicit, t.Device.AgentID)
		}
	}
	if unlinked {
		scope, err := s.endpointScope(r.Context())
		if err != nil {
			return a, err
		}
		if scope != nil {
			return a, httpError{http.StatusForbidden, mdmUnlinkedOutOfScope}
		}
		ceiling, err := s.actionCeiling(r.Context(), "mdm")
		if err != nil {
			return a, err
		}
		if ceiling != nil {
			return a, httpError{http.StatusForbidden, mdmUnlinkedOutOfGroup}
		}
	}
	return a, nil
}

// POST /api/mdm/commands
func (s *Server) handleMDMBulkCommand(w http.ResponseWriter, r *http.Request) {
	var req mdmBulkRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.RequestType == "" {
		http.Error(w, "request_type is required", http.StatusBadRequest)
		return
	}
	// The caller leaving must not stop the request halfway through a group.
	ctx := context.WithoutCancel(r.Context())
	if s.mdmActiveConfig(ctx) == nil {
		http.Error(w, "Apple MDM is off", http.StatusConflict)
		return
	}
	info, targets, err := s.mdmBulkTargets(ctx, req)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	p := mdm.CommandParams{Identifier: strings.TrimSpace(req.Identifier)}
	profileName, err := s.mdmProfileParams(ctx, req.RequestType, req.ProfileID, &p)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	if p.Identifier == mdm.EnrollmentIdentifier {
		http.Error(w, "that is the enrollment profile: removing it would unenroll every one of these Macs", http.StatusBadRequest)
		return
	}
	// The gate resolved the group a moment ago; a Mac that joined it since
	// is checked here rather than let through.
	scope, err := s.endpointScope(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	ceiling, err := s.actionCeiling(ctx, "mdm")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	approvalID, _ := approvalGranted(ctx)
	who := auth.CurrentUser(ctx).Username
	out := mdmBulkResponse{Results: make([]mdmBulkResult, 0, len(targets))}
	var wake []string
	for _, t := range targets {
		res := mdmBulkResult{UDID: t.UDID}
		if d := t.Device; d != nil {
			res.DeviceName, res.SerialNumber = d.DeviceName, d.SerialNumber
		}
		switch d := t.Device; {
		case d == nil:
			res.Error = "no such device"
		case !d.Enrolled:
			res.Error = "this Mac is not enrolled"
		case scope != nil && !scope[d.AgentID]:
			res.Error = "outside your management rights"
		case ceiling != nil && !ceiling[d.AgentID]:
			res.Error = "outside the mdm action group"
		case info.Update && mdm.UpdatesSupported(d.OSVersion) != nil:
			res.Error = mdm.UpdatesSupported(d.OSVersion).Error()
		default:
			if err := s.auditStrict(ctx, auditEvent{Action: "mdm.command", Actor: who, Target: info.Label + " on " + mdmDeviceLabel(d),
				AgentID: d.AgentID, Severity: "notice", Detail: map[string]any{"udid": d.UDID, "serial": d.SerialNumber,
					"request_type": req.RequestType, "profile": profileName, "identifier": p.Identifier, "approval_id": approvalID,
					"group_id": req.GroupID, "macs_in_request": len(targets)}}); err != nil {
				res.Error = "the command could not be recorded in the audit log, so it was not sent"
				break
			}
			cmd, err := s.mdmEnqueue(ctx, d, req.RequestType, p, req.ProfileID, who, approvalID)
			if err != nil {
				res.Error = err.Error()
				break
			}
			res.Queued, res.CommandUUID = true, cmd.UUID
			wake = append(wake, d.UDID)
		}
		if res.Queued {
			out.Queued++
		} else {
			out.Failed++
		}
		out.Results = append(out.Results, res)
	}
	go s.mdmPushAll(ctx, wake)
	writeJSONResponse(w, out)
}

// mdmPushAll wakes several devices, a few at a time.
func (s *Server) mdmPushAll(ctx context.Context, udids []string) {
	sem := make(chan struct{}, mdmPushParallel)
	var wg sync.WaitGroup
	for _, u := range udids {
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() { <-sem; wg.Done() }()
			s.mdmPush(ctx, u)
		}()
	}
	wg.Wait()
}
