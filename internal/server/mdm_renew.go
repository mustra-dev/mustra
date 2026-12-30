package server

// Renewing the identity an enrolled Mac signs its messages with. It lasts
// about 13 months, and a Mac whose identity has expired can no longer be
// managed until it enrolls again.
//
// The renewal is the enrollment profile sent again through InstallProfile
// with a new identity in it. Apple documents both halves: "Replace the
// profile that contains your MDM payload before any of the certificates in
// that profile expire" (Managing certificates for device management
// services and devices), and in com.apple.mdm.yaml, that a device rejects
// an update to an installed MDM payload whose topic, server URL or check-in
// URL differ or which adds an access right. Hence:
//
//   - The profile keeps the identifier, topic, rights and the URLs the Mac
//     enrolled with, and keeps or omits the user channel as it did: a Mac
//     refuses to have it added or removed. The bootstrap token may be added,
//     so a renewal is also how a Mac enrolled before mustra kept those
//     learns that it can escrow one.
//   - The new identity is bound to the Mac when it is issued. Its key is
//     made while the Mac is fetching the command and goes out in that
//     answer, as at enrollment: it is never stored, sealed or not.
//   - The old identity stays the Mac's own until the Mac signs a message
//     with the new one. An Authenticate is not enough, because Apple says
//     the install may still fail after it. A renewal that fails, is lost
//     or is never fetched therefore changes nothing.

import (
	"context"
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
	// mdmRenewBefore is when renewing starts, leaving weeks of attempts
	// for a Mac that is away before mdmRenewWarn puts it in the Guide.
	mdmRenewBefore = 60 * 24 * time.Hour
	mdmRenewWarn   = 30 * 24 * time.Hour
	// mdmRenewRetry spaces the attempts on one Mac, and mdmRenewPerPass
	// bounds one pass, so Macs enrolled on one day do not all renew at once.
	mdmRenewRetry   = 7 * 24 * time.Hour
	mdmRenewPerPass = 25
	// mdmRenewGrace is how long a replaced identity still works. A Mac may
	// have signed its answer to the renewal with the old one after first
	// using the new one, and refusing a Mac's message risks its enrollment.
	mdmRenewGrace = 24 * time.Hour
)

// mdmPendingRenewal reports whether ident was issued to replace the
// identity dev uses and has not been used yet.
func mdmPendingRenewal(ident *store.MDMIdentity, dev *store.MDMDevice) bool {
	return ident.Renews != "" && ident.RetireAt == nil && ident.UDID == dev.UDID && ident.Serial != dev.IdentitySerial
}

// mdmDeviceUnderRenewal decides on a message signed by an identity of the
// device's other than its current one: a renewed identity becomes the
// current one, and one that was replaced works until its grace runs out.
func (s *Server) mdmDeviceUnderRenewal(ctx context.Context, ident *store.MDMIdentity, dev *store.MDMDevice) (*store.MDMDevice, error) {
	if ident.RetireAt != nil {
		return dev, nil // past it, mdmAuthenticate has already refused
	}
	if !mdmPendingRenewal(ident, dev) {
		return nil, errors.New("the device is enrolled under another identity")
	}
	promoted, err := s.store.PromoteMDMIdentity(ctx, dev.UDID, ident.Serial, mdmRenewGrace)
	if err != nil {
		return nil, errMDMLookup{err}
	}
	now, err := s.store.GetMDMDevice(ctx, dev.UDID)
	if err != nil {
		return nil, errMDMLookup{err}
	}
	// Not promoted by this request, but current: another message of the
	// same Mac came first.
	if now == nil || now.IdentitySerial != ident.Serial {
		return nil, errors.New("the renewed identity is older than the one the device uses")
	}
	if promoted {
		s.audit(ctx, auditEvent{Action: "mdm.identity_renewed", Actor: mdmDeviceActor, Target: mdmDeviceLabel(now), AgentID: now.AgentID,
			Severity: "notice", Detail: map[string]any{"udid": now.UDID, "serial": now.SerialNumber, "identity_serial": ident.Serial,
				"replaces": ident.Renews, "expires": ident.NotAfter}})
	}
	return now, nil
}

// mdmRenewalPayload makes the command that renews dev's identity.
func (s *Server) mdmRenewalPayload(ctx context.Context, dev *store.MDMDevice, commandUUID string) ([]byte, error) {
	cfg := s.mdmActiveConfig(ctx)
	if cfg == nil {
		return nil, errors.New("Apple MDM is off")
	}
	if !strings.EqualFold(dev.Topic, cfg.PushTopic) {
		return nil, errors.New("the push topic has changed since this Mac enrolled, and a Mac refuses an update that changes it")
	}
	cur, err := s.store.GetMDMIdentity(ctx, dev.IdentitySerial)
	if err != nil {
		return nil, err
	}
	if cur == nil {
		return nil, errors.New("the Mac's current identity is not on record")
	}
	base := cur.BaseURL
	if base == "" {
		// Enrolled before the URL was recorded. If the console has moved
		// since, the Mac rejects the update and keeps what it has.
		if base, err = s.agentPublicURL(ctx); err != nil {
			return nil, err
		}
	}
	ca, err := s.mdmCA(cfg)
	if err != nil {
		return nil, err
	}
	profile, _, _, err := s.mdmIssueEnrollment(ctx, cfg, ca, firstNonEmptyString(cur.TokenID, dev.UDID),
		store.MDMIdentity{TokenID: cur.TokenID, UDID: dev.UDID, Renews: cur.Serial, BaseURL: base, UserChannel: cur.UserChannel})
	if err != nil {
		return nil, err
	}
	return mdm.WrapInstallProfile(commandUUID, profile)
}

// mdmQueueRenewal queues a renewal. It carries no payload: see
// mdmRenewalPayload.
func (s *Server) mdmQueueRenewal(ctx context.Context, dev *store.MDMDevice, requestedBy, approvalID string) (*store.MDMCommand, error) {
	c := store.MDMCommand{UUID: mdm.NewCommandUUID(), UDID: dev.UDID, RequestType: mdm.CmdRenewIdentity, Payload: []byte{},
		RequestedBy: requestedBy, ApprovalID: approvalID}
	if err := s.auditStrict(ctx, auditEvent{Action: "mdm.command", Actor: requestedBy, Target: "Renew identity on " + mdmDeviceLabel(dev),
		AgentID: dev.AgentID, Severity: "notice", Detail: map[string]any{"udid": dev.UDID, "serial": dev.SerialNumber,
			"request_type": c.RequestType, "identity_expires": dev.IdentityExpiresAt, "approval_id": approvalID}}); err != nil {
		return nil, httpError{http.StatusServiceUnavailable, "the command could not be recorded in the audit log, so it was not sent"}
	}
	if err := s.store.EnqueueMDMCommand(ctx, c); err != nil {
		return nil, err
	}
	return s.store.GetMDMCommand(ctx, c.UUID)
}

// mdmRenewDue queues renewals for the Macs whose identity runs out soonest,
// and for those whose identity is from a CA that was replaced.
func (s *Server) mdmRenewDue(ctx context.Context) {
	now := time.Now()
	since, oldCA := now.Add(-mdmRenewRetry), ""
	if cfg := s.mdmActiveConfig(ctx); cfg != nil && cfg.OldCACertPEM != "" {
		if old, err := mdm.ParseCertPEM(cfg.OldCACertPEM); err == nil {
			oldCA = mdm.Fingerprint(old)
		}
		// A renewal from before the CA was replaced came from the old one,
		// so it is no reason to wait.
		if cfg.CARotatedAt != nil && cfg.CARotatedAt.After(since) {
			since = *cfg.CARotatedAt
		}
	}
	devs, err := s.store.MDMDevicesToRenew(ctx, now.Add(mdmRenewBefore), since, oldCA, mdmRenewPerPass)
	if err != nil {
		s.logger.Warn("apple mdm: looking for identities to renew failed", "error", err)
		return
	}
	for i := range devs {
		if _, err := s.mdmQueueRenewal(ctx, &devs[i], mdmDeviceActor, ""); err != nil {
			s.logger.Warn("apple mdm: queueing an identity renewal failed", "udid", devs[i].UDID, "error", err)
			continue
		}
		s.mdmPush(ctx, devs[i].UDID)
	}
}

// POST /api/mdm/devices/{id}/renew-identity
func (s *Server) handleRenewMDMIdentity(w http.ResponseWriter, r *http.Request) {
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
	if !dev.Enrolled {
		http.Error(w, "this Mac is not enrolled", http.StatusConflict)
		return
	}
	if dev.IdentityExpiresAt == nil || time.Now().After(*dev.IdentityExpiresAt) {
		http.Error(w, "this Mac's identity has expired, so it can no longer fetch a new one; enroll it again with an enrollment link", http.StatusConflict)
		return
	}
	cmds, err := s.store.ListMDMCommands(ctx, dev.UDID, 500)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if slices.ContainsFunc(cmds, func(c store.MDMCommand) bool {
		return c.RequestType == mdm.CmdRenewIdentity && mdm.Pending(c.State)
	}) {
		http.Error(w, "a renewal is already waiting for this Mac", http.StatusConflict)
		return
	}
	approvalID, _ := approvalGranted(ctx)
	cmd, err := s.mdmQueueRenewal(ctx, dev, auth.CurrentUser(ctx).Username, approvalID)
	if err != nil {
		writeHTTPError(w, err)
		return
	}
	go s.mdmPush(context.WithoutCancel(ctx), dev.UDID)
	writeJSONResponse(w, mdmCommandResponse{Command: *cmd,
		Message: "Queued. The Mac keeps its current identity until it has used the new one."})
}

// guideMDM: Macs whose identity runs out although renewing has been tried
// for weeks, and those whose identity already has.
func (s *Server) guideMDM(ctx context.Context) ([]guideItem, error) {
	if s.mdmActiveConfig(ctx) == nil {
		return nil, nil
	}
	devs, err := s.store.ListMDMDevices(ctx, "")
	if err != nil {
		return nil, err
	}
	return mdmExpiryItems(devs, time.Now()), nil
}

func mdmExpiryItems(devs []store.MDMDevice, now time.Time) []guideItem {
	var expired, soon []string
	for i := range devs {
		d := &devs[i]
		if !d.Enrolled || d.IdentityExpiresAt == nil {
			continue
		}
		switch left := d.IdentityExpiresAt.Sub(now); {
		case left <= 0:
			expired = append(expired, mdmDeviceLabel(d))
		case left <= mdmRenewWarn:
			soon = append(soon, fmt.Sprintf("%s on %s", mdmDeviceLabel(d), d.IdentityExpiresAt.UTC().Format("2006-01-02")))
		}
	}
	names := func(l []string) string {
		if len(l) > 6 {
			return strings.Join(l[:6], ", ") + fmt.Sprintf(" and %d more", len(l)-6)
		}
		return strings.Join(l, ", ")
	}
	var out []guideItem
	if len(expired) > 0 {
		out = append(out, guideItem{key: "identity-expired", kind: "guidance", severity: "high", count: len(expired),
			title:  fmt.Sprintf("%d Mac(s) can no longer be managed: their MDM identity has expired", len(expired)),
			detail: names(expired) + ". Remove the enrollment profile on each Mac and enroll it again with an enrollment link.", link: "/mdm#devices"})
	}
	if len(soon) > 0 {
		out = append(out, guideItem{key: "identity-expiring", kind: "guidance", severity: "medium", count: len(soon),
			title: fmt.Sprintf("%d Mac(s) have an MDM identity that expires within %d days", len(soon), int(mdmRenewWarn.Hours()/24)),
			detail: names(soon) + ". mustra has been trying to renew them; the Mac may be offline or have refused. " +
				"See its commands under Apple MDM, and enroll it again if the renewal keeps failing.", link: "/mdm#devices"})
	}
	return out
}
