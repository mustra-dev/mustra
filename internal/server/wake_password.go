package server

import (
	"context"
	"net/http"

	"github.com/mustra-dev/mustra/internal/server/auth"
)

// Remembered SecureOn passwords. A schedule that wakes endpoints first has
// nobody to type one, so without this it cannot wake a card that asks for it.

func wakePasswordAAD(agentID string) string { return "wake_password/" + agentID }

// rememberWakePassword seals the password for each endpoint.
func (s *Server) rememberWakePassword(ctx context.Context, ids []string, password string) error {
	who := auth.CurrentUser(ctx).Username
	for _, id := range ids {
		sealed, err := sealWith(s.vault, wakePasswordAAD(id), password)
		if err != nil {
			return err
		}
		if err := s.store.SaveWakePassword(ctx, id, sealed, who); err != nil {
			return err
		}
	}
	return nil
}

// wakePasswords is what each target of the plan is sent: the one given for
// this wake, else the one remembered for that endpoint. One that cannot be
// read is left out, and the card then ignores the packet.
func (s *Server) wakePasswords(ctx context.Context, plan []wakePlanTarget, given string) []string {
	out := make([]string, len(plan))
	ids := make([]string, len(plan))
	for i, p := range plan {
		out[i], ids[i] = given, p.AgentID
	}
	if given != "" {
		return out
	}
	saved, err := s.store.WakePasswords(ctx, ids)
	if err != nil {
		s.logger.Warn("read remembered wake passwords", "error", err)
		return out
	}
	for i, id := range ids {
		if out[i], err = openWith(s.vault, wakePasswordAAD(id), saved[id]); err != nil {
			s.logger.Warn("a remembered wake password could not be opened", "agent_id", id, "error", err)
			out[i] = ""
		}
	}
	return out
}

// handleForgetWakePassword answers DELETE /api/agents/{id}/wake-password.
func (s *Server) handleForgetWakePassword(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.store.DeleteWakePassword(r.Context(), id); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "endpoint.wake_password_forget", Actor: auth.CurrentUser(r.Context()).Username, Target: id, AgentID: id})
	w.WriteHeader(http.StatusNoContent)
}
