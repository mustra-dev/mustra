package server

// The device-facing half of Apple MDM: the enrollment profile download and
// the two endpoints an enrolled Mac talks to (Apple's "check-in" and
// "server" URLs). None of them has a console session; each authenticates
// differently:
//
//   - GET /mdm/enroll/{token}: the enrollment token in the path, which an
//     administrator minted and which runs out (mdm_setup_api.go).
//   - PUT /mdm/checkin and PUT /mdm/connect: the device identity the
//     enrollment profile installed, proven per request by the Mdm-Signature
//     header (or a TLS client certificate when mustra terminates TLS
//     itself; see internal/mdm/identity.go), and then matched to the UDID
//     the message names. An identity speaks for one device only.
//
// Every refusal of a device answers 401 with the same text, so nobody
// probing the endpoints learns which check failed; the server log says.
// The exception is an identity this server issued and has no record of,
// which only its holder can show (mdmAuthenticate).
// With the MDM off all three answer 404, as if the feature were absent.

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/store"
)

const mdmDeviceActor = "apple-mdm"

// mdmActiveConfig returns the configuration when the MDM is on and
// complete, or nil.
func (s *Server) mdmActiveConfig(ctx context.Context) *store.MDMConfig {
	if s.store == nil {
		return nil
	}
	cfg, err := s.store.GetMDMConfig(ctx)
	if err != nil || !cfg.Enabled || cfg.CACertPEM == "" || cfg.PushTopic == "" {
		return nil
	}
	return cfg
}

// GET /mdm/enroll/{token}
func (s *Server) handleMDMEnroll(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfg := s.mdmActiveConfig(ctx)
	token := r.PathValue("token")
	if cfg == nil || !strings.HasPrefix(token, mdmTokenPrefix) || len(token) > 100 {
		http.NotFound(w, r)
		return
	}
	base, err := s.agentPublicURL(ctx)
	if err != nil || !strings.HasPrefix(base, "https://") {
		http.NotFound(w, r)
		return
	}
	open, err := s.store.MDMEnrollTokenOpen(ctx, hashToken(token))
	if err != nil {
		http.Error(w, "enrollment is unavailable right now", http.StatusServiceUnavailable)
		return
	}
	if !open {
		// Unknown, revoked, expired and used up all look the same.
		http.NotFound(w, r)
		return
	}
	if r.Method == http.MethodHead {
		// Something looks at the link, such as the chat it was sent in. Most
		// links work once, and that is for the Mac.
		w.Header().Set("Content-Type", "application/x-apple-aspen-config")
		w.Header().Set("Cache-Control", "no-store")
		return
	}
	ca, err := s.mdmCA(cfg)
	if err != nil {
		s.logger.Error("apple mdm: the CA cannot be opened", "error", err)
		http.Error(w, "enrollment is unavailable right now", http.StatusServiceUnavailable)
		return
	}
	tokenID, err := s.store.UseMDMEnrollToken(ctx, hashToken(token))
	if err != nil {
		http.Error(w, "enrollment is unavailable right now", http.StatusServiceUnavailable)
		return
	}
	if tokenID == "" {
		// Somebody else took the last use just now.
		http.NotFound(w, r)
		return
	}
	profile, id, signed, err := s.mdmIssueEnrollment(ctx, cfg, ca, tokenID, store.MDMIdentity{TokenID: tokenID, BaseURL: base, UserChannel: true})
	if err != nil {
		s.logger.Error("apple mdm: making an enrollment profile failed", "token_id", tokenID, "error", err)
		if err := s.store.ReturnMDMEnrollToken(context.WithoutCancel(ctx), tokenID); err != nil {
			s.logger.Warn("apple mdm: the failed enrollment used up one use of its link", "token_id", tokenID, "error", err)
		}
		http.Error(w, "enrollment is unavailable right now", http.StatusServiceUnavailable)
		return
	}
	s.audit(ctx, auditEvent{Action: "mdm.enrollment_profile", Actor: mdmDeviceActor, Target: "enrollment token " + tokenID, Severity: "notice",
		Detail: map[string]any{"token_id": tokenID, "identity_serial": mdm.SerialHex(id.Cert), "signed": signed, "from": clientAddr(r)}})
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="enroll.mobileconfig"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(profile)
}

// mdmIssueEnrollment issues a device identity, records it, and returns the
// enrollment profile that carries it, signed when a signer is set up. rec
// says what the identity is for; the key is only in the profile returned
// and is never stored.
func (s *Server) mdmIssueEnrollment(ctx context.Context, cfg *store.MDMConfig, ca *mdm.CA, label string, rec store.MDMIdentity) (profile []byte, id *mdm.Identity, signed bool, err error) {
	if id, err = ca.Issue(label); err != nil {
		return nil, nil, false, err
	}
	rec.Serial, rec.Fingerprint, rec.NotAfter = mdm.SerialHex(id.Cert), mdm.Fingerprint(id.Cert), id.Cert.NotAfter
	rec.CA, rec.BootstrapToken = mdm.Fingerprint(ca.Cert), true
	if err := s.store.CreateMDMIdentity(ctx, rec); err != nil {
		return nil, nil, false, err
	}
	profile, err = mdm.EnrollmentProfile(mdm.EnrollmentOptions{ServerURL: rec.BaseURL + "/mdm/connect", CheckInURL: rec.BaseURL + "/mdm/checkin",
		Topic: cfg.PushTopic, Identity: id, Organization: cfg.Organization, UserChannel: rec.UserChannel})
	if err != nil {
		return nil, nil, false, err
	}
	if cfg.SignCertPEM != "" {
		if out, serr := s.mdmSignProfile(cfg, profile); serr != nil {
			// An unsigned profile still enrolls; the Mac shows it as
			// unverified. Better than no enrollment over a lapsed signer.
			s.logger.Warn("apple mdm: signing the enrollment profile failed; serving it unsigned", "error", serr)
		} else {
			profile, signed = out, true
		}
	}
	return profile, id, signed, nil
}

func (s *Server) mdmSignProfile(cfg *store.MDMConfig, profile []byte) ([]byte, error) {
	certs, err := mdm.ParseCertsPEM(cfg.SignCertPEM)
	if err != nil {
		return nil, err
	}
	keyPEM, err := s.mdmOpen(mdmAADSignKey, cfg.SignKeySealed)
	if err != nil {
		return nil, err
	}
	key, err := mdm.ParseKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	return mdm.SignProfile(profile, certs[0], key, certs[1:])
}

// clientAddr is the requester's address for an audit row: the proxy's
// forwarded address when there is one, as it is only a record.
func clientAddr(r *http.Request) string {
	if f := r.Header.Get("X-Forwarded-For"); f != "" {
		return strings.TrimSpace(strings.Split(f, ",")[0])
	}
	return r.RemoteAddr
}

var errMDMRefused = errors.New("refused")

// errMDMLookup is a failure to find out whether a device may speak, as
// opposed to a finding that it may not.
type errMDMLookup struct{ error }

func (e errMDMLookup) Unwrap() error { return e.error }

// mdmAuthenticate reads and authenticates a device request. It returns
// the body and the issued identity that signed it, or writes the refusal.
func (s *Server) mdmAuthenticate(w http.ResponseWriter, r *http.Request, cfg *store.MDMConfig) ([]byte, *store.MDMIdentity, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mdm.MaxMessageBytes))
	if err != nil {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return nil, nil, false
	}
	cas, err := mdmTrustedCAs(cfg)
	if err != nil {
		http.NotFound(w, r)
		return nil, nil, false
	}
	var peer []*x509.Certificate
	if r.TLS != nil {
		peer = r.TLS.PeerCertificates
	}
	leaf, err := mdm.VerifyRequest(cas, body, r.Header.Get("Mdm-Signature"), peer, time.Now())
	if err != nil {
		s.mdmRefuse(w, r, "", err)
		return nil, nil, false
	}
	ident, err := s.store.GetMDMIdentity(r.Context(), mdm.SerialHex(leaf))
	if err != nil {
		http.Error(w, "try again later", http.StatusServiceUnavailable)
		return nil, nil, false
	}
	if ident == nil {
		// This server's CA signed it, and identities are revoked but never
		// removed, so a restore took its record: the Mac enrolled, or renewed
		// its identity, after the backup was made. A 401 has it delete its
		// enrollment and every profile that came with it.
		s.logger.Warn("apple mdm: a Mac enrolled after the restored backup was made is not known to this server; enroll it again with a new link",
			"identity", leaf.Subject.CommonName, "serial", mdm.SerialHex(leaf), "from", clientAddr(r))
		http.Error(w, "try again later", http.StatusServiceUnavailable)
		return nil, nil, false
	}
	if ident.RevokedAt != nil || ident.Fingerprint != mdm.Fingerprint(leaf) {
		s.mdmRefuse(w, r, "", errors.New("the identity is revoked"))
		return nil, nil, false
	}
	return body, ident, true
}

// mdmRefuse logs why a device request was refused and answers 401.
//
// Not when the answer could not be looked up: a Mac takes a 401 as the end
// of its enrollment, and asks again after a 503.
func (s *Server) mdmRefuse(w http.ResponseWriter, r *http.Request, udid string, why error) {
	var lookup errMDMLookup
	if errors.As(why, &lookup) {
		s.logger.Error("apple mdm: checking a device request failed", "path", r.URL.Path, "udid", udid, "error", why)
		http.Error(w, "try again later", http.StatusServiceUnavailable)
		return
	}
	s.logger.Warn("apple mdm: device request refused", "path", r.URL.Path, "udid", udid, "from", clientAddr(r), "reason", why)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// mdmDeviceFor returns the device the identity speaks for, when it is the
// one the message names; nil (refused) otherwise.
func (s *Server) mdmDeviceFor(ctx context.Context, ident *store.MDMIdentity, udid string) (*store.MDMDevice, error) {
	if ident.UDID == "" || ident.UDID != udid {
		return nil, errors.New("the identity does not belong to the device the message names")
	}
	dev, err := s.store.GetMDMDevice(ctx, udid)
	if err != nil {
		return nil, errMDMLookup{err}
	}
	if dev == nil {
		return nil, errors.New("the device is unknown")
	}
	if dev.IdentitySerial == ident.Serial {
		return dev, nil
	}
	return s.mdmDeviceUnderRenewal(ctx, ident, dev)
}

// PUT /mdm/checkin
func (s *Server) handleMDMCheckin(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfg := s.mdmActiveConfig(ctx)
	if cfg == nil {
		http.NotFound(w, r)
		return
	}
	body, ident, ok := s.mdmAuthenticate(w, r, cfg)
	if !ok {
		return
	}
	msg, err := mdm.ParseCheckin(body)
	if errors.Is(err, mdm.ErrUserChannel) {
		// Apple: a server that does not manage a user answers 410, and the
		// Mac does not ask again until that user's next login.
		http.Error(w, "this user is not managed", http.StatusGone)
		return
	}
	if err != nil {
		s.logger.Warn("apple mdm: malformed check-in", "error", err, "from", clientAddr(r))
		http.Error(w, "malformed check-in", http.StatusBadRequest)
		return
	}
	if msg.UserID != "" {
		s.mdmUserCheckin(w, r, cfg, ident, msg)
		return
	}
	switch msg.MessageType {
	case mdm.MsgSetBootstrapToken, mdm.MsgGetBootstrapToken:
		s.mdmCheckinBootstrapToken(w, r, ident, msg)
	case mdm.MsgDeclarativeManagement:
		s.mdmCheckinDeclarative(w, r, ident, msg)
	case mdm.MsgAuthenticate:
		s.mdmCheckinAuthenticate(w, r, cfg, ident, msg)
	case mdm.MsgTokenUpdate:
		s.mdmCheckinTokenUpdate(w, r, cfg, ident, msg)
	case mdm.MsgCheckOut:
		dev, err := s.mdmDeviceFor(ctx, ident, msg.UDID)
		if err != nil || dev == nil {
			s.mdmRefuse(w, r, msg.UDID, firstErr(err, errMDMRefused))
			return
		}
		if err := s.store.MDMCheckOut(ctx, msg.UDID); err != nil {
			http.Error(w, "try again later", http.StatusServiceUnavailable)
			return
		}
		s.audit(ctx, auditEvent{Action: "mdm.device_checked_out", Actor: mdmDeviceActor, Target: mdmDeviceLabel(dev), AgentID: dev.AgentID,
			Severity: "notice", Detail: map[string]any{"udid": dev.UDID, "serial": dev.SerialNumber}})
		w.WriteHeader(http.StatusOK)
	}
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}

func (s *Server) mdmCheckinAuthenticate(w http.ResponseWriter, r *http.Request, cfg *store.MDMConfig, ident *store.MDMIdentity, msg *mdm.CheckinMessage) {
	ctx := r.Context()
	if err := msg.CheckTopic(cfg.PushTopic); err != nil {
		s.mdmRefuse(w, r, msg.UDID, err)
		return
	}
	prev, err := s.store.GetMDMDevice(ctx, msg.UDID)
	if err != nil {
		http.Error(w, "try again later", http.StatusServiceUnavailable)
		return
	}
	if prev != nil && prev.Enrolled && mdmPendingRenewal(ident, prev) {
		// The Mac is installing its renewed profile. Apple: an Authenticate
		// does not mean the install succeeded, so the enrollment stays as it
		// is until the Mac uses the new identity for anything else.
		_ = s.store.TouchMDMDevice(ctx, msg.UDID)
		w.WriteHeader(http.StatusOK)
		return
	}
	// A UDID is not a secret. Anyone holding a fresh identity (any
	// enrollment link) could otherwise claim an enrolled Mac's UDID, take
	// over its record and revoke the real Mac's identity. A Mac enrolling
	// again normally checked out when its profile was removed; one that
	// did not (erased, say) is forgotten in the console first.
	if prev != nil && prev.Enrolled && prev.IdentitySerial != "" && prev.IdentitySerial != ident.Serial {
		if old, err := s.store.GetMDMIdentity(ctx, prev.IdentitySerial); err != nil {
			http.Error(w, "try again later", http.StatusServiceUnavailable)
			return
		} else if old != nil && old.RevokedAt == nil && time.Now().Before(old.NotAfter) {
			s.mdmRefuse(w, r, msg.UDID, errors.New("this UDID is enrolled under another identity; forget the Mac in the console before enrolling it again"))
			return
		}
	}
	// First use binds the identity to this UDID; afterwards it can only
	// ever authenticate that device again.
	bound, err := s.store.BindMDMIdentity(ctx, ident.Serial, msg.UDID)
	if err != nil {
		http.Error(w, "try again later", http.StatusServiceUnavailable)
		return
	}
	if !bound {
		s.mdmRefuse(w, r, msg.UDID, errors.New("the identity already belongs to another device"))
		return
	}
	if err := s.store.MDMAuthenticate(ctx, msg, ident.Serial); err != nil {
		http.Error(w, "try again later", http.StatusServiceUnavailable)
		return
	}
	// Enrolling again replaces the identity: the old one stops working.
	if err := s.store.RevokeMDMIdentities(ctx, msg.UDID, ident.Serial); err != nil {
		s.logger.Warn("apple mdm: revoking a re-enrolled device's old identities failed", "udid", msg.UDID, "error", err)
	}
	s.mdmLinkAgent(ctx, msg.UDID, msg.SerialNumber)
	dev := &store.MDMDevice{UDID: msg.UDID, SerialNumber: msg.SerialNumber, DeviceName: msg.DeviceName}
	if prev != nil {
		dev.AgentID = prev.AgentID
	}
	s.audit(ctx, auditEvent{Action: "mdm.device_authenticated", Actor: mdmDeviceActor, Target: mdmDeviceLabel(dev), AgentID: dev.AgentID,
		Severity: "notice", Detail: map[string]any{"udid": msg.UDID, "serial": msg.SerialNumber, "model": msg.Model,
			"os_version": msg.OSVersion, "re_enrollment": prev != nil, "token_id": ident.TokenID}})
	w.WriteHeader(http.StatusOK)
}

func (s *Server) mdmCheckinTokenUpdate(w http.ResponseWriter, r *http.Request, cfg *store.MDMConfig, ident *store.MDMIdentity, msg *mdm.CheckinMessage) {
	ctx := r.Context()
	if err := msg.CheckTopic(cfg.PushTopic); err != nil {
		s.mdmRefuse(w, r, msg.UDID, err)
		return
	}
	dev, err := s.mdmDeviceFor(ctx, ident, msg.UDID)
	if err != nil || dev == nil {
		s.mdmRefuse(w, r, msg.UDID, firstErr(err, errMDMRefused))
		return
	}
	if err := s.store.MDMTokenUpdate(ctx, msg.UDID, msg.Token, msg.PushMagic); err != nil {
		http.Error(w, "try again later", http.StatusServiceUnavailable)
		return
	}
	if !dev.Enrolled {
		// The first TokenUpdate completes enrollment. Ask the Mac about
		// itself straight away, so its page is not empty.
		s.audit(ctx, auditEvent{Action: "mdm.device_enrolled", Actor: mdmDeviceActor, Target: mdmDeviceLabel(dev), AgentID: dev.AgentID,
			Severity: "notice", Detail: map[string]any{"udid": dev.UDID, "serial": dev.SerialNumber}})
		dev.Enrolled = true
		for _, rt := range []string{mdm.CmdDeviceInformation, mdm.CmdSecurityInfo, mdm.CmdProfileList} {
			if _, err := s.mdmEnqueue(ctx, dev, rt, mdm.CommandParams{}, "", mdmDeviceActor, ""); err != nil {
				s.logger.Warn("apple mdm: queueing the first inventory failed", "udid", dev.UDID, "error", err)
			}
		}
		go s.mdmPush(context.WithoutCancel(ctx), dev.UDID)
	}
	w.WriteHeader(http.StatusOK)
}

// maxStoredResult bounds one command's stored answer.
const maxStoredResult = 4 << 20

// PUT /mdm/connect
func (s *Server) handleMDMConnect(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfg := s.mdmActiveConfig(ctx)
	if cfg == nil {
		http.NotFound(w, r)
		return
	}
	body, ident, ok := s.mdmAuthenticate(w, r, cfg)
	if !ok {
		return
	}
	rep, err := mdm.ParseReport(body)
	if err != nil {
		s.logger.Warn("apple mdm: malformed command report", "error", err, "from", clientAddr(r))
		http.Error(w, "malformed report", http.StatusBadRequest)
		return
	}
	dev, err := s.mdmDeviceFor(ctx, ident, rep.UDID)
	if err != nil || dev == nil || !dev.Enrolled {
		s.mdmRefuse(w, r, rep.UDID, firstErr(err, errors.New("the device is not enrolled")))
		return
	}
	_ = s.store.TouchMDMDevice(ctx, dev.UDID)
	if rep.UserID != "" {
		u, err := s.store.GetMDMUser(ctx, dev.UDID, rep.UserID)
		if err != nil {
			http.Error(w, "try again later", http.StatusServiceUnavailable)
			return
		}
		if u == nil {
			// Not 401: a Mac takes that as a sign its own enrollment is over.
			s.logger.Warn("apple mdm: command report for a user without a channel", "udid", dev.UDID, "from", clientAddr(r))
			http.Error(w, "this user is not managed", http.StatusBadRequest)
			return
		}
		_ = s.store.TouchMDMUser(ctx, dev.UDID, rep.UserID)
	}
	if rep.Status == mdm.StatusIdle {
		if err := s.store.MDMIdle(ctx, dev.UDID, rep.UserID); err != nil {
			http.Error(w, "try again later", http.StatusServiceUnavailable)
			return
		}
	} else if err := s.mdmTakeReport(ctx, dev, rep); err != nil {
		http.Error(w, "try again later", http.StatusServiceUnavailable)
		return
	}
	s.mdmSendNext(w, r, dev, rep.UserID)
}

// mdmTakeReport records a device's report about one command.
func (s *Server) mdmTakeReport(ctx context.Context, dev *store.MDMDevice, rep *mdm.CommandReport) error {
	cmd, err := s.store.GetMDMCommand(ctx, rep.CommandUUID)
	if err != nil {
		return err
	}
	if cmd == nil || cmd.UDID != dev.UDID || cmd.UserID != rep.UserID {
		// Not one of ours for this device and channel (another MDM's, or
		// deleted with its history): nothing to record, and the device
		// moves on.
		s.logger.Info("apple mdm: report for an unknown command", "udid", dev.UDID, "command", rep.CommandUUID, "status", rep.Status)
		return nil
	}
	var result json.RawMessage
	if key := mdm.ResultKey(cmd.RequestType); key != "" && rep.Status == mdm.StatusAcknowledged {
		if v, ok := rep.Raw[key]; ok {
			b, err := json.Marshal(mdm.JSONValue(v, 512))
			if err == nil && len(b) <= maxStoredResult {
				result = b
			}
		}
	}
	var chain json.RawMessage
	if len(rep.ErrorChain) > 0 {
		chain, _ = json.Marshal(rep.ErrorChain)
	}
	updated, err := s.store.MDMRecordReport(ctx, dev.UDID, cmd.UUID, rep.Status, result, chain)
	if errors.Is(err, mdm.ErrAlreadyFinal) {
		return nil
	}
	if err != nil {
		return err
	}
	if updated == nil {
		return nil
	}
	info, _ := mdm.LookupCommand(cmd.RequestType)
	if result != nil && cmd.UserID != "" {
		if err := s.store.SetMDMUserProfiles(ctx, dev.UDID, cmd.UserID, result); err != nil {
			s.logger.Warn("apple mdm: storing a user's profiles failed", "udid", dev.UDID, "error", err)
		}
	} else if result != nil && info.Query {
		if err := s.store.SetMDMDeviceResult(ctx, dev.UDID, cmd.RequestType, result); err != nil {
			s.logger.Warn("apple mdm: storing a command's answer on the device failed", "udid", dev.UDID, "error", err)
		}
		if cmd.RequestType == mdm.CmdDeviceInformation {
			var info struct {
				SerialNumber string
			}
			if json.Unmarshal(result, &info) == nil && info.SerialNumber != "" {
				s.mdmLinkAgent(ctx, dev.UDID, info.SerialNumber)
			}
			s.mdmNoteOSUpdate(ctx, dev.UDID)
		}
	}
	if !info.Query && mdm.Final(updated.State) {
		s.mdmAuditResult(ctx, dev, cmd, updated.State, rep.ErrorChain)
		// Keep the installed-profile list current after a change to it.
		// After a renewal it also gives the Mac something to sign with the
		// new identity.
		if (cmd.RequestType == mdm.CmdInstallProfile || cmd.RequestType == mdm.CmdRemoveProfile || cmd.RequestType == mdm.CmdRenewIdentity) && updated.State == mdm.StateAcknowledged {
			if _, err := s.mdmEnqueue(ctx, dev, mdm.CmdProfileList, mdm.CommandParams{UserID: cmd.UserID}, "", mdmDeviceActor, ""); err != nil {
				s.logger.Warn("apple mdm: queueing a profile list refresh failed", "udid", dev.UDID, "error", err)
			}
		}
		if cmd.RequestType == mdm.CmdDeclarativeManagement && updated.State == mdm.StateAcknowledged {
			if err := s.store.SetMDMDeclarativeOn(ctx, dev.UDID); err != nil {
				s.logger.Warn("apple mdm: recording declarative management failed", "udid", dev.UDID, "error", err)
			}
		}
		// "Acknowledged" only says the Mac scheduled the update. Ask how it
		// stands in this session; mdmFollowUpdates asks again later.
		if cmd.RequestType == mdm.CmdScheduleOSUpdate && updated.State == mdm.StateAcknowledged {
			if _, err := s.mdmEnqueue(ctx, dev, mdm.CmdOSUpdateStatus, mdm.CommandParams{}, "", mdmDeviceActor, ""); err != nil {
				s.logger.Warn("apple mdm: asking for an update's progress failed", "udid", dev.UDID, "error", err)
			}
		}
	}
	return nil
}

// mdmSendNext answers a connect request with the device's next command,
// or its user's, or an empty 200 when that queue is empty. An empty answer
// ends the session, so a command that cannot be sent is failed and the one
// behind it goes out instead.
func (s *Server) mdmSendNext(w http.ResponseWriter, r *http.Request, dev *store.MDMDevice, userID string) {
	ctx := r.Context()
	for {
		cmd, err := s.store.MDMNextCommand(ctx, dev.UDID, userID)
		if err != nil {
			http.Error(w, "try again later", http.StatusServiceUnavailable)
			return
		}
		if cmd == nil {
			w.WriteHeader(http.StatusOK)
			return
		}
		payload, reason := s.mdmCommandPayload(ctx, dev, cmd)
		if reason == "" {
			w.Header().Set("Content-Type", "application/xml; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write(payload)
			return
		}
		errs := []mdm.ErrorChainItem{{ErrorDomain: "mustra", LocalizedDescription: reason}}
		chain, _ := json.Marshal(errs)
		if _, err := s.store.MDMRecordReport(ctx, dev.UDID, cmd.UUID, mdm.StatusError, nil, chain); err != nil {
			http.Error(w, "try again later", http.StatusServiceUnavailable)
			return
		}
		if info, _ := mdm.LookupCommand(cmd.RequestType); !info.Query {
			s.mdmAuditResult(ctx, dev, cmd, mdm.StateError, errs)
		}
	}
}

// mdmCommandPayload is what is sent for cmd, or why it cannot be sent.
func (s *Server) mdmCommandPayload(ctx context.Context, dev *store.MDMDevice, cmd *store.MDMCommand) (payload []byte, reason string) {
	if cmd.RequestType == mdm.CmdRenewIdentity {
		payload, err := s.mdmRenewalPayload(ctx, dev, cmd.UUID)
		if err != nil {
			s.logger.Error("apple mdm: an identity renewal cannot be made; failing it", "udid", dev.UDID, "command", cmd.UUID, "error", err)
			return nil, "the renewal could not be made on the server: " + err.Error()
		}
		return payload, ""
	}
	if !cmd.PayloadSealed {
		return cmd.Payload, ""
	}
	plain, err := s.mdmOpen(mdmPayloadAAD(cmd.UUID), string(cmd.Payload))
	if err != nil {
		s.logger.Error("apple mdm: a sealed command cannot be opened; failing it", "command", cmd.UUID, "error", err)
		return nil, "the command could not be decrypted on the server"
	}
	return []byte(plain), ""
}

// mdmAuditResult puts the outcome of a command that changes the Mac on the
// audit trail, next to who asked for it.
func (s *Server) mdmAuditResult(ctx context.Context, dev *store.MDMDevice, cmd *store.MDMCommand, state string, errs []mdm.ErrorChainItem) {
	outcome, sev := "ok", "notice"
	if state != mdm.StateAcknowledged {
		outcome, sev = "failed", "warning"
	}
	s.audit(ctx, auditEvent{Action: "mdm.command_result", Actor: mdmDeviceActor, Target: cmd.RequestType + " on " + mdmDeviceLabel(dev),
		AgentID: dev.AgentID, Outcome: outcome, Severity: sev,
		Detail: map[string]any{"udid": dev.UDID, "command": cmd.UUID, "state": state, "requested_by": cmd.RequestedBy, "user_id": cmd.UserID, "errors": errs}})
}

func mdmDeviceLabel(d *store.MDMDevice) string {
	switch {
	case d.DeviceName != "" && d.SerialNumber != "":
		return d.DeviceName + " (" + d.SerialNumber + ")"
	case d.DeviceName != "":
		return d.DeviceName
	case d.SerialNumber != "":
		return d.SerialNumber
	}
	return d.UDID
}

// mdmLinkAgent ties the device to the mustra agent on the same Mac, by
// serial number. A serial number reported by more than one endpoint links
// to none: guessing would put one Mac's commands on another's page.
func (s *Server) mdmLinkAgent(ctx context.Context, udid, serial string) {
	bySerial, err := s.mdmAgentsBySerial(ctx)
	if err == nil {
		err = s.store.SetMDMDeviceAgent(ctx, udid, bySerial[strings.ToUpper(strings.TrimSpace(serial))])
	}
	if err != nil {
		s.logger.Warn("apple mdm: linking a device to its endpoint failed", "udid", udid, "error", err)
	}
}

// mdmAgentsBySerial maps each Mac's serial number (from the hardware
// sensor) to its agent, leaving out serials more than one agent reports. An
// error is not "no agents": taking it for that unlinks every Mac.
func (s *Server) mdmAgentsBySerial(ctx context.Context) (map[string]string, error) {
	out := map[string]string{}
	rows, err := s.store.ListSensorDataForSensor(ctx, "hardware")
	if err != nil {
		return nil, err
	}
	dup := map[string]bool{}
	for _, row := range rows {
		if row.OS != "darwin" {
			continue
		}
		var hw []struct {
			Serial string `json:"serial"`
		}
		if json.Unmarshal(row.Data, &hw) != nil || len(hw) == 0 {
			continue
		}
		serial := strings.ToUpper(strings.TrimSpace(hw[0].Serial))
		if serial == "" {
			continue
		}
		if prev, ok := out[serial]; ok && prev != row.AgentID {
			dup[serial] = true
		}
		out[serial] = row.AgentID
	}
	for k := range dup {
		delete(out, k)
	}
	return out, nil
}

// mdmRelinkDevices keeps each device tied to the endpoint that reports its
// serial number now.
func (s *Server) mdmRelinkDevices(ctx context.Context) {
	bySerial, err := s.mdmAgentsBySerial(ctx)
	if err != nil {
		s.logger.Warn("apple mdm: could not read which endpoint each device is", "error", err)
		return
	}
	devs, err := s.store.ListMDMDevices(ctx, "")
	if err != nil {
		return
	}
	for _, d := range devs {
		if want := bySerial[strings.ToUpper(d.SerialNumber)]; want != d.AgentID {
			_ = s.store.SetMDMDeviceAgent(ctx, d.UDID, want)
		}
	}
}
