package server

// The macOS user channel. A Mac whose enrollment profile announced it opens
// a second connection for the local user who enrolled it (or, after
// Automated Device Enrollment, the one it made): a TokenUpdate naming the
// user, then command reports naming the user, all signed with the Mac's own
// identity. Profiles sent there belong to that user alone.
//
// Accepted is the local user the Mac itself names. A network or mobile
// account first sends UserAuthenticate, to have its password checked
// against a directory; mustra has none to ask, so it answers 410, the way
// Apple has a server decline a user (mdm.ErrUserChannel).

import (
	"context"
	"net/http"
	"strings"

	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/store"
)

// mdmMaxUsers bounds the users one Mac can register. macOS opens the
// channel for one local user; the rest is room for accounts that came and
// went, not a feature.
const mdmMaxUsers = 20

func (s *Server) mdmUserCheckin(w http.ResponseWriter, r *http.Request, cfg *store.MDMConfig, ident *store.MDMIdentity, msg *mdm.CheckinMessage) {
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
	user := store.MDMUser{UDID: dev.UDID, UserID: msg.UserID, ShortName: mdmShortText(msg.UserShortName), LongName: mdmShortText(msg.UserLongName),
		PushToken: msg.Token, PushMagic: msg.PushMagic}
	event := auditEvent{Actor: mdmDeviceActor, Target: mdmUserLabel(&user) + " on " + mdmDeviceLabel(dev), AgentID: dev.AgentID, Severity: "notice",
		Detail: map[string]any{"udid": dev.UDID, "user_id": user.UserID, "user": user.ShortName}}
	if msg.MessageType == mdm.MsgCheckOut {
		// The user's channel only: the Mac stays enrolled.
		if err := s.store.DeleteMDMUser(ctx, dev.UDID, msg.UserID); err != nil {
			http.Error(w, "try again later", http.StatusServiceUnavailable)
			return
		}
		event.Action = "mdm.user_checked_out"
		s.audit(ctx, event)
		w.WriteHeader(http.StatusOK)
		return
	}
	if !ident.UserChannel {
		http.Error(w, "this user is not managed", http.StatusGone)
		return
	}
	if !dev.Enrolled {
		// The Mac's own TokenUpdate completes the enrollment and comes first.
		http.Error(w, "try again later", http.StatusServiceUnavailable)
		return
	}
	isNew, ok, err := s.store.UpsertMDMUser(ctx, user, mdmMaxUsers)
	if err != nil {
		http.Error(w, "try again later", http.StatusServiceUnavailable)
		return
	}
	if !ok {
		s.logger.Warn("apple mdm: a Mac named too many users", "udid", dev.UDID, "limit", mdmMaxUsers)
		http.Error(w, "this user is not managed", http.StatusGone)
		return
	}
	if isNew {
		event.Action = "mdm.user_enrolled"
		s.audit(ctx, event)
		if _, err := s.mdmEnqueue(ctx, dev, mdm.CmdProfileList, mdm.CommandParams{UserID: user.UserID}, "", mdmDeviceActor, ""); err != nil {
			s.logger.Warn("apple mdm: asking for a user's profiles failed", "udid", dev.UDID, "error", err)
		}
		go s.mdmPushUser(context.WithoutCancel(ctx), dev.UDID, user.UserID)
	}
	w.WriteHeader(http.StatusOK)
}

func mdmUserLabel(u *store.MDMUser) string {
	return firstNonEmptyString(firstNonEmptyString(u.ShortName, u.LongName), u.UserID)
}

// mdmShortText bounds a name a device sent.
func mdmShortText(v string) string {
	v = strings.ReplaceAll(strings.ToValidUTF8(v, ""), "\x00", "")
	if r := []rune(v); len(r) > 200 {
		v = string(r[:200])
	}
	return strings.TrimSpace(v)
}
