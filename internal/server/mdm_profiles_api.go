package server

// The Apple MDM profile library: configuration profiles, their versions
// and history, and which Macs have them. Everything here is deploy.manage,
// because a profile can hold passwords and certificates.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// mdmProfilesResponse is what GET /api/mdm/profiles answers.
type mdmProfilesResponse struct {
	Profiles []store.MDMProfile `json:"profiles"`
}

// GET /api/mdm/profiles
func (s *Server) handleListMDMProfiles(w http.ResponseWriter, r *http.Request) {
	ps, err := s.store.ListMDMProfiles(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, mdmProfilesResponse{Profiles: ps})
}

// mdmUploadProfileRequest is the body of POST /api/mdm/profiles.
type mdmUploadProfileRequest struct {
	// Name is the library's name for it; the profile's own display name
	// when empty.
	Name string `json:"name"`
	// Content is the .mobileconfig, signed or not, base64.
	Content string `json:"content" api:"required"`
}

// readMDMProfile decodes a base64 .mobileconfig and reads it.
func readMDMProfile(content string) ([]byte, *mdm.ProfileInfo, error) {
	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(content))
	if err != nil {
		return nil, nil, httpError{http.StatusBadRequest, "content is not base64"}
	}
	info, err := mdm.ParseProfile(data)
	if err != nil {
		return nil, nil, httpError{http.StatusBadRequest, err.Error()}
	}
	return data, info, nil
}

func profileSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

const maxMDMProfileName = 200

// POST /api/mdm/profiles
func (s *Server) handleUploadMDMProfile(w http.ResponseWriter, r *http.Request) {
	var req mdmUploadProfileRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*mdm.MaxProfileBytes)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		http.Error(w, "content is required", http.StatusBadRequest)
		return
	}
	data, info, err := readMDMProfile(req.Content)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	name := strings.TrimSpace(firstNonEmptyString(req.Name, info.DisplayName))
	if len(name) > maxMDMProfileName {
		http.Error(w, "the name is limited to 200 characters", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	p := store.MDMProfile{ID: newID("mdmp-"), Name: name, Identifier: info.Identifier, DisplayName: info.DisplayName,
		Description: info.Description, Organization: info.Organization, PayloadTypes: info.PayloadTypes, Signed: info.Signed,
		Content: data, SHA256: profileSHA256(data), Size: len(data), CreatedBy: auth.CurrentUser(ctx).Username, CreatedAt: time.Now()}
	if err := s.store.CreateMDMProfile(ctx, p, info.UUID); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(ctx, auditEvent{Action: "mdm.profile_added", Actor: p.CreatedBy, Target: p.Name, Severity: "notice",
		Detail: map[string]any{"id": p.ID, "identifier": p.Identifier, "payload_types": p.PayloadTypes, "sha256": p.SHA256}})
	w.WriteHeader(http.StatusCreated)
	writeJSONResponse(w, p)
}

// mdmReplaceProfileRequest is the body of PUT /api/mdm/profiles/{id}.
type mdmReplaceProfileRequest struct {
	// Name is the library's new name for it; unchanged when empty.
	Name string `json:"name,omitempty"`
	// Content is the new .mobileconfig, signed or not, base64. It must have
	// the same PayloadIdentifier. Leave it out to rename only.
	Content string `json:"content,omitempty"`
}

// PUT /api/mdm/profiles/{id}
//
// It changes the library only: a Mac keeps the version it has until the
// profile is installed on it again.
func (s *Server) handleReplaceMDMProfile(w http.ResponseWriter, r *http.Request) {
	var req mdmReplaceProfileRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*mdm.MaxProfileBytes)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	old, err := s.store.GetMDMProfile(ctx, r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if old == nil {
		http.Error(w, "no such profile", http.StatusNotFound)
		return
	}
	oldInfo, err := mdm.ParseProfile(old.Content)
	if err != nil {
		http.Error(w, "the stored profile cannot be read: "+err.Error(), http.StatusInternalServerError)
		return
	}
	p, uuid := *old, oldInfo.UUID
	change := store.MDMProfileChange{Actor: auth.CurrentUser(ctx).Username, Action: "renamed", Identifier: old.Identifier}
	if name := strings.TrimSpace(req.Name); name != "" && name != old.Name {
		if len(name) > maxMDMProfileName {
			http.Error(w, "the name is limited to 200 characters", http.StatusBadRequest)
			return
		}
		p.Name = name
		change.Changes = append(change.Changes, "Renamed from "+old.Name+" to "+name)
	}
	if strings.TrimSpace(req.Content) != "" {
		data, info, err := readMDMProfile(req.Content)
		if err != nil {
			writeHTTPError(w, err)
			return
		}
		if info.Identifier != old.Identifier {
			http.Error(w, "the new version has another identifier ("+info.Identifier+"): a Mac would keep both, so add it as a profile of its own", http.StatusBadRequest)
			return
		}
		if sha := profileSHA256(data); sha != old.SHA256 {
			diff, err := mdm.ProfileChanges(old.Content, data)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			change.Action, change.Changes = "replaced", append(change.Changes, diff...)
			p.DisplayName, p.Description, p.Organization, p.PayloadTypes, p.Signed = info.DisplayName, info.Description, info.Organization, info.PayloadTypes, info.Signed
			p.Content, p.SHA256, p.Size, uuid = data, sha, len(data), info.UUID
		}
	}
	if len(change.Changes) == 0 {
		http.Error(w, "nothing to change: the name and the profile are the same", http.StatusBadRequest)
		return
	}
	change.SHA256, change.PayloadUUID = p.SHA256, uuid
	ok, err := s.store.ReplaceMDMProfile(ctx, p, old.SHA256, oldInfo.UUID, change)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "somebody else changed this profile meanwhile; reload and try again", http.StatusConflict)
		return
	}
	s.audit(ctx, auditEvent{Action: "mdm.profile_" + change.Action, Actor: change.Actor, Target: p.Name, Severity: "notice",
		Detail: map[string]any{"id": p.ID, "identifier": p.Identifier, "changes": change.Changes, "sha256": p.SHA256, "previous_sha256": old.SHA256}})
	saved, err := s.store.GetMDMProfile(ctx, p.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if saved == nil {
		http.Error(w, "no such profile", http.StatusNotFound)
		return
	}
	writeJSONResponse(w, *saved)
}

// mdmProfileHistoryResponse is what GET /api/mdm/profiles/{id}/history answers.
type mdmProfileHistoryResponse struct {
	// Changes are the newest 200, newest first.
	Changes []store.MDMProfileChange `json:"changes"`
	// Total counts every change, listed or not.
	Total int `json:"total"`
}

// GET /api/mdm/profiles/{id}/history
func (s *Server) handleMDMProfileHistory(w http.ResponseWriter, r *http.Request) {
	list, total, err := s.store.ListMDMProfileHistory(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if len(list) == 0 {
		http.Error(w, "no such profile", http.StatusNotFound)
		return
	}
	writeJSONResponse(w, mdmProfileHistoryResponse{Changes: list, Total: total})
}

// mdmProfileMac is one enrolled Mac a library profile concerns.
type mdmProfileMac struct {
	UDID         string `json:"udid"`
	DeviceName   string `json:"device_name"`
	SerialNumber string `json:"serial_number"`
	AgentID      string `json:"agent_id"`
	// Version is what the Mac's last profile list says it has: current,
	// older (an earlier version from this library), different (the same
	// identifier, but no version this library has held), unknown (it is
	// there, but its versions share one PayloadUUID and mustra did not
	// install it) or none.
	Version string `json:"version"`
	// ReportedAt is when the Mac last sent its profile list; absent when
	// it never has.
	ReportedAt *time.Time `json:"reported_at,omitempty"`
	// Unconfirmed says the profile was sent and no profile list since then
	// has confirmed it.
	Unconfirmed bool `json:"unconfirmed"`
	// SentState is the state of the last install command for it, with when
	// it was asked for and by whom.
	SentState string          `json:"sent_state,omitempty"`
	SentAt    *time.Time      `json:"sent_at,omitempty"`
	SentBy    string          `json:"sent_by,omitempty"`
	SentError json.RawMessage `json:"sent_error,omitempty"`
}

// mdmProfileMacsResponse is what GET /api/mdm/profiles/{id}/macs answers.
type mdmProfileMacsResponse struct {
	// Macs are the enrolled Macs that have the profile or were sent it.
	Macs []mdmProfileMac `json:"macs"`
	// Without counts the enrolled Macs whose profile list lacks it and
	// that were not sent it; NotReported those that never sent a list.
	Without     int `json:"without"`
	NotReported int `json:"not_reported"`
}

// GET /api/mdm/profiles/{id}/macs
func (s *Server) handleMDMProfileMacs(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p, err := s.store.GetMDMProfile(ctx, r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if p == nil {
		http.Error(w, "no such profile", http.StatusNotFound)
		return
	}
	info, err := mdm.ParseProfile(p.Content)
	if err != nil {
		http.Error(w, "the stored profile cannot be read: "+err.Error(), http.StatusInternalServerError)
		return
	}
	until := p.CreatedAt
	if p.UpdatedAt != nil {
		until = *p.UpdatedAt
	}
	versions, err := s.store.MDMProfileVersions(ctx, p.Identifier, until)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	devs, err := s.store.MDMProfileDevices(ctx, p.ID, p.Identifier)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	out := mdmProfileMacsResponse{Macs: []mdmProfileMac{}}
	for _, d := range devs {
		m := mdmProfileMac{UDID: d.UDID, DeviceName: d.DeviceName, SerialNumber: d.SerialNumber, AgentID: d.AgentID,
			ReportedAt: d.ReportedAt, Version: mdmProfileVersion(d, info.UUID, p.SHA256, versions)}
		if d.RequestType == mdm.CmdInstallProfile {
			m.SentState, m.SentAt, m.SentBy = d.State, d.CreatedAt, d.RequestedBy
			if d.State == mdm.StateError || d.State == mdm.StateFormatError {
				m.SentError = d.ErrorChain
			}
			m.Unconfirmed = mdm.Pending(d.State) ||
				d.State == mdm.StateAcknowledged && (d.ReportedAt == nil || d.FinishedAt != nil && d.ReportedAt.Before(*d.FinishedAt))
		}
		switch {
		case m.Version != "none" || m.SentState != "":
			out.Macs = append(out.Macs, m)
		case d.ReportedAt == nil:
			out.NotReported++
		default:
			out.Without++
		}
	}
	writeJSONResponse(w, out)
}

// mdmProfileVersion says which version of a library profile a Mac's last
// profile list shows. The list carries a PayloadUUID and no content, and
// some tools keep the UUID when a profile is edited; what the Mac last
// confirmed installing decides then, and without that nothing is claimed.
func mdmProfileVersion(d store.MDMProfileOnDevice, uuid, sha string, versions map[string][]string) string {
	if !d.Installed {
		return "none"
	}
	if d.PayloadUUID != uuid {
		if _, known := versions[d.PayloadUUID]; known {
			return "older"
		}
		return "different"
	}
	shared := slices.ContainsFunc(versions[uuid], func(v string) bool { return v != sha })
	switch {
	case !shared || d.AckedSHA256 == sha:
		return "current"
	case d.AckedSHA256 != "":
		return "older"
	}
	return "unknown"
}

// GET /api/mdm/profiles/{id}/download
func (s *Server) handleDownloadMDMProfile(w http.ResponseWriter, r *http.Request) {
	p, err := s.store.GetMDMProfile(r.Context(), r.PathValue("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if p == nil {
		http.Error(w, "no such profile", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="`+mdmSafeFilename(p.Identifier)+`.mobileconfig"`)
	_, _ = w.Write(p.Content)
}

func mdmSafeFilename(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '_'
	}, s)
}

// DELETE /api/mdm/profiles/{id}
func (s *Server) handleDeleteMDMProfile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	ok, err := s.store.DeleteMDMProfile(ctx, r.PathValue("id"), auth.CurrentUser(ctx).Username)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "no such profile", http.StatusNotFound)
		return
	}
	s.audit(ctx, auditEvent{Action: "mdm.profile_deleted", Actor: auth.CurrentUser(ctx).Username, Target: r.PathValue("id"), Severity: "notice"})
	writeJSONResponse(w, mdmDeleteResponse{Deleted: true})
}
