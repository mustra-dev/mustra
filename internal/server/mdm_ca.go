package server

// Replacing the MDM CA without enrolling every Mac again. Rotating makes a
// new CA that issues every identity from then on, while identities from the
// old one keep working. The renewal loop (mdm_renew.go) then moves the Macs
// over, a few per pass, and the old CA stays trusted until somebody retires
// it, naming how many Macs that cuts off.

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// mdmCAMacsShown bounds the Macs a rotation lists; the count is complete.
const mdmCAMacsShown = 200

// mdmCAMac is a Mac still using an identity from the replaced CA.
type mdmCAMac struct {
	UDID         string    `json:"udid"`
	DeviceName   string    `json:"device_name"`
	SerialNumber string    `json:"serial_number"`
	LastSeenAt   time.Time `json:"last_seen_at"`
}

// mdmCARotation is how far replacing the MDM CA has come.
type mdmCARotation struct {
	Old       *mdmCertSummary `json:"old"`
	RotatedAt *time.Time      `json:"rotated_at,omitempty"`
	// Remaining counts the enrolled Macs that still use the old CA:
	// retiring it now would cut them off. Macs lists up to 200 of them,
	// the most recently seen first.
	Remaining int        `json:"remaining"`
	Macs      []mdmCAMac `json:"macs"`
	// UnusedProfiles counts enrollment profiles downloaded before the
	// change and not installed yet. They stop working too.
	UnusedProfiles int `json:"unused_profiles"`
}

func (s *Server) mdmCARotationView(ctx context.Context, cfg *store.MDMConfig) (*mdmCARotation, error) {
	if cfg.OldCACertPEM == "" {
		return nil, nil
	}
	old, err := mdm.ParseCertPEM(cfg.OldCACertPEM)
	if err != nil {
		return nil, err
	}
	use, err := s.store.MDMCAUsers(ctx, mdm.Fingerprint(old))
	if err != nil {
		return nil, err
	}
	v := &mdmCARotation{Old: summarizeCert(old), RotatedAt: cfg.CARotatedAt, Remaining: len(use.Macs), Macs: []mdmCAMac{}, UnusedProfiles: use.Unused}
	for _, d := range use.Macs[:min(len(use.Macs), mdmCAMacsShown)] {
		v.Macs = append(v.Macs, mdmCAMac{UDID: d.UDID, DeviceName: d.DeviceName, SerialNumber: d.SerialNumber, LastSeenAt: d.LastSeenAt})
	}
	return v, nil
}

// POST /api/mdm/ca/rotate
func (s *Server) handleMDMRotateCA(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminOr(w, r, auth.PermIntegrationsManage, "change Apple MDM") {
		return
	}
	ctx := r.Context()
	if s.vault == nil {
		http.Error(w, errMDMNoVault.Error(), http.StatusServiceUnavailable)
		return
	}
	cfg, err := s.store.GetMDMConfig(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if cfg.CACertPEM == "" {
		http.Error(w, "there is no MDM CA to replace yet", http.StatusConflict)
		return
	}
	if cfg.OldCACertPEM != "" {
		http.Error(w, "the CA before this one is still trusted; retire it before replacing the CA again", http.StatusConflict)
		return
	}
	old, err := mdm.ParseCertPEM(cfg.CACertPEM)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	certPEM, keyPEM, err := mdm.NewCA(cfg.Organization)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	sealed, err := s.mdmSeal(mdmAADCAKey, keyPEM)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	who := auth.CurrentUser(ctx).Username
	next, _ := mdm.ParseCertPEM(certPEM)
	if err := s.auditStrict(ctx, auditEvent{Action: "mdm.ca_rotated", Actor: who, Target: "Apple MDM CA", Severity: "warning",
		Detail: map[string]any{"old_serial": mdm.SerialHex(old), "new_serial": mdm.SerialHex(next)}}); err != nil {
		http.Error(w, "the change could not be recorded in the audit log, so it was not made", http.StatusServiceUnavailable)
		return
	}
	ok, err := s.store.RotateMDMCA(ctx, cfg.CACertPEM, mdm.Fingerprint(old), certPEM, sealed, who)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "the MDM CA was changed meanwhile; reload and try again", http.StatusConflict)
		return
	}
	s.handleGetMDMSettings(w, r)
}

// mdmRetireCARequest is the body of POST /api/mdm/ca/retire.
type mdmRetireCARequest struct {
	// CutOff is how many Macs you accept to cut off: the remaining count
	// the settings show. With any other number nothing is done.
	CutOff *int `json:"cut_off" api:"required"`
}

// POST /api/mdm/ca/retire
func (s *Server) handleMDMRetireCA(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdminOr(w, r, auth.PermIntegrationsManage, "change Apple MDM") {
		return
	}
	var req mdmRetireCARequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	ctx := r.Context()
	cfg, err := s.store.GetMDMConfig(ctx)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rot, err := s.mdmCARotationView(ctx, cfg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if rot == nil {
		http.Error(w, "no earlier MDM CA is trusted, so there is none to retire", http.StatusConflict)
		return
	}
	if req.CutOff == nil {
		http.Error(w, "cut_off is required: retiring the old CA now cuts off "+mdmPlural(rot.Remaining, "Mac"), http.StatusBadRequest)
		return
	}
	refuse := func(n int) {
		http.Error(w, "retiring the old CA now cuts off "+mdmPlural(n, "Mac")+", not "+mdmPlural(*req.CutOff, "Mac")+
			"; each would have to enroll again. Nothing was changed.", http.StatusConflict)
	}
	if *req.CutOff != rot.Remaining {
		refuse(rot.Remaining)
		return
	}
	who := auth.CurrentUser(ctx).Username
	if err := s.auditStrict(ctx, auditEvent{Action: "mdm.ca_retire", Actor: who, Target: "Apple MDM CA " + rot.Old.Serial, Severity: "warning",
		Detail: map[string]any{"cut_off": rot.Remaining, "macs": rot.Macs, "unused_profiles": rot.UnusedProfiles}}); err != nil {
		http.Error(w, "the change could not be recorded in the audit log, so it was not made", http.StatusServiceUnavailable)
		return
	}
	n, ok, err := s.store.RetireMDMCA(ctx, cfg.OldCACertPEM, rot.Old.Fingerprint, *req.CutOff, who)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		// A Mac renewed, enrolled or left in the moment between.
		s.audit(ctx, auditEvent{Action: "mdm.ca_retire", Actor: who, Target: "Apple MDM CA " + rot.Old.Serial, Outcome: "failed", Severity: "notice",
			Detail: map[string]any{"reason": "the number of Macs changed meanwhile"}})
		refuse(n)
		return
	}
	s.handleGetMDMSettings(w, r)
}
