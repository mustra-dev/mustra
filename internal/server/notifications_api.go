package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Console notifications. See internal/store/notifications.go for why these
// exist alongside the audit log rather than instead of it.

// notify raises a notification. It never returns an error and never blocks
// the thing that raised it: a deployment must not fail because the console
// could not tell somebody about it.
func (s *Server) notify(ctx context.Context, severity, source, title, body, link string) {
	s.notifyWithActions(ctx, severity, source, title, body, link, nil)
}

// notifyRequest raises a notification for something waiting on a
// decision, with Approve and Deny buttons for chat integrations that open
// /approve for that one request.
func (s *Server) notifyRequest(ctx context.Context, severity, source, title, body, link, kind, id string, canDeny bool) {
	base := "/approve?kind=" + url.QueryEscape(kind) + "&id=" + url.QueryEscape(id)
	actions := []eventAction{{Label: "Approve", Link: base + "&decision=approve", Style: "primary"}}
	if canDeny {
		actions = append(actions, eventAction{Label: "Deny", Link: base + "&decision=deny", Style: "danger"})
	}
	actions = append(actions, eventAction{Label: "Details", Link: base})
	s.notifyWithActions(ctx, severity, source, title, body, link, actions)
}

func (s *Server) notifyWithActions(ctx context.Context, severity, source, title, body, link string, actions []eventAction) {
	s.raiseNotification(ctx, severity, source, title, body, link, "", nil, actions)
}

// notifyWithDetail raises a notification whose integration event names
// the endpoint and carries structured evidence (a detection's rule, file
// hash, matched event), so a SIEM receiving it does not have to parse the
// body.
func (s *Server) notifyWithDetail(ctx context.Context, severity, source, title, body, link, agentID string, detail map[string]any) {
	s.raiseNotification(ctx, severity, source, title, body, link, agentID, detail, nil)
}

func (s *Server) raiseNotification(ctx context.Context, severity, source, title, body, link, agentID string, extra map[string]any, actions []eventAction) {
	n := store.Notification{
		ID: idgen.New("ntf-"), Severity: severity, Title: title,
		Body: body, Source: source, Link: link,
	}
	// What it is about is recorded already and will not be announced again. So
	// it is announced when the server is just being stopped or the page that
	// asked was closed, and to the integrations when the list cannot take it.
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := s.store.CreateNotification(saveCtx, n); err != nil {
		s.logger.Warn("could not list a notification in the console", "title", title, "error", err)
	}
	// Anything that can start a playbook hangs off this one call, because
	// this is the one place a Guide item is raised. Detached and
	// best-effort: a trigger that cannot start must never stop the operator
	// being told, which is the part that always matters.
	go s.fireEventTriggers(context.WithoutCancel(ctx), n)
	detail := map[string]any{"source": source}
	for k, v := range extra {
		detail[k] = v
	}
	s.emitEvent(integrationEvent{Type: "alert", Title: title, Body: body, Severity: severity, Link: link,
		AgentID: agentID, Detail: detail, Actions: actions})
}

// listNotificationsResponse is what GET /api/notifications answers.
type listNotificationsResponse struct {
	Notifications []store.Notification `json:"notifications"`
	Unread        int                  `json:"unread"`
}

// notificationListRows is how many of the newest notifications the list holds.
const notificationListRows = 50

func (s *Server) handleListNotifications(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(r.Context())
	if u == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	items, _, err := s.store.ListNotifications(r.Context(), u.ID, notificationListRows)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// All of them, like the badge: counted in the list alone, older unread
	// ones left a badge that nothing in the menu could clear.
	unread, err := s.store.UnreadNotificationCount(r.Context(), u.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if items == nil {
		items = []store.Notification{}
	}
	writeJSONResponse(w, listNotificationsResponse{Notifications: items, Unread: unread})
}

// notificationCountResponse is what GET /api/notifications/count answers.
type notificationCountResponse struct {
	Unread int `json:"unread"`
}

// handleNotificationCount backs the badge, which is polled. Kept separate
// from the list so refreshing a number does not fetch fifty rows.
func (s *Server) handleNotificationCount(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(r.Context())
	if u == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	n, err := s.store.UnreadNotificationCount(r.Context(), u.ID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, notificationCountResponse{Unread: n})
}

func (s *Server) handleReadNotification(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(r.Context())
	if u == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	var err error
	if id == "all" {
		err = s.store.MarkAllNotificationsRead(r.Context(), u.ID)
	} else {
		err = s.store.MarkNotificationRead(r.Context(), u.ID, id)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
