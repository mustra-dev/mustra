package server

// Bootstrap token escrow. A Mac makes a bootstrap token, sends it here
// (SetBootstrapToken) and asks for it back (GetBootstrapToken) when it has
// to authorise something a user would otherwise type a password for, such
// as a software update on Apple silicon. Whoever holds it can do the same,
// so it is sealed by the vault under the Mac's UDID, goes only to the Mac
// whose identity signed the request, and is in no console answer, log line
// or audit row.

import (
	"context"
	"net/http"

	"github.com/mustra-dev/mustra/internal/mdm"
	"github.com/mustra-dev/mustra/internal/store"
)

func (s *Server) mdmCheckinBootstrapToken(w http.ResponseWriter, r *http.Request, ident *store.MDMIdentity, msg *mdm.CheckinMessage) {
	ctx := r.Context()
	if msg.UDID == "" {
		msg.UDID = ident.UDID
	}
	dev, err := s.mdmDeviceFor(ctx, ident, msg.UDID)
	if err != nil || dev == nil {
		s.mdmRefuse(w, r, msg.UDID, firstErr(err, errMDMRefused))
		return
	}
	held, err := s.mdmHeldBootstrapToken(ctx, dev.UDID)
	if err != nil {
		s.logger.Error("apple mdm: a stored bootstrap token cannot be read", "udid", dev.UDID, "error", err)
		if msg.MessageType == mdm.MsgGetBootstrapToken {
			http.Error(w, "try again later", http.StatusServiceUnavailable)
			return
		}
		held = "" // the Mac is replacing it
	}
	event := auditEvent{Actor: mdmDeviceActor, Target: mdmDeviceLabel(dev), AgentID: dev.AgentID, Severity: "notice",
		Detail: map[string]any{"udid": dev.UDID, "serial": dev.SerialNumber}}

	if msg.MessageType == mdm.MsgGetBootstrapToken {
		answer := map[string]any{}
		if held != "" && dev.Enrolled {
			answer["BootstrapToken"] = []byte(held)
			event.Action = "mdm.bootstrap_token_returned"
			s.audit(ctx, event)
		}
		// Without the key, the answer Apple asks for when none is held.
		body, err := mdm.Encode(answer)
		if err != nil {
			http.Error(w, "try again later", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(body)
		return
	}

	token := string(msg.BootstrapToken)
	if token == held {
		// Sent again unchanged: "held since" keeps meaning since when.
		w.WriteHeader(http.StatusOK)
		return
	}
	sealed := ""
	event.Action = "mdm.bootstrap_token_removed"
	if token != "" {
		if sealed, err = s.mdmSeal(mdmBootstrapAAD(dev.UDID), token); err != nil {
			s.logger.Error("apple mdm: a bootstrap token cannot be stored", "udid", dev.UDID, "error", err)
			http.Error(w, "try again later", http.StatusServiceUnavailable)
			return
		}
		event.Action = "mdm.bootstrap_token_stored"
	}
	if err := s.store.SetMDMBootstrapToken(ctx, dev.UDID, sealed); err != nil {
		http.Error(w, "try again later", http.StatusServiceUnavailable)
		return
	}
	s.audit(ctx, event)
	w.WriteHeader(http.StatusOK)
}

// mdmHeldBootstrapToken opens the token held for a Mac; "" when none is.
func (s *Server) mdmHeldBootstrapToken(ctx context.Context, udid string) (string, error) {
	sealed, err := s.store.GetMDMBootstrapToken(ctx, udid)
	if err != nil || sealed == "" {
		return "", err
	}
	return s.mdmOpen(mdmBootstrapAAD(udid), sealed)
}
