package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// "Get help" in the Self Service window files a triage item
// (proto.HelpRequest). The words come from whoever sits at the endpoint.
// They are cleaned and bounded again here, are shown only as the item's
// text, and are kept out of the audit log and approval summaries, which
// other systems and the assistant read (triageItemLabel).

const (
	settingSelfServiceHelp = "selfservice.help" // "off" turns it off
	selfServiceHelpActor   = "self-service"
	// helpPerEndpointDay is above what a well-behaved agent sends in a day
	// and has queued from before.
	helpPerEndpointDay = 25
	// helpLateAfter is when a request says it was written earlier than it
	// arrived.
	helpLateAfter = 15 * time.Minute
)

var helpRequestID = regexp.MustCompile(`^help-[0-9a-f]{32}$`)

func (s *Server) selfServiceHelpEnabled(ctx context.Context) (bool, error) {
	v, err := s.store.GetSetting(ctx, settingSelfServiceHelp)
	return v != "off", err
}

// selfServiceHelpReply adds the help form and the state of this endpoint's
// requests to a state reply. When the setting cannot be read both are left
// out, and the window has no form until its next check-in.
func (s *Server) selfServiceHelpReply(ctx context.Context, agentID string, reply *proto.SelfServiceReply) {
	on, err := s.selfServiceHelpEnabled(ctx)
	if err != nil {
		return
	}
	reply.Help = &proto.SelfServiceHelp{Enabled: on}
	items, err := s.store.HelpRequestItems(ctx, agentID, 20)
	if err != nil {
		s.logger.Warn("read help requests", "agent_id", agentID, "error", err)
		return
	}
	for _, it := range items {
		reply.Help.Requests = append(reply.Help.Requests, proto.HelpRequestStatus{ID: strings.TrimPrefix(it.ExternalRef, agentID+"/"), Status: it.Status})
	}
}

// consumeHelpRequest files a request. res.AgentID is the connection's, not
// the message's. An error is a failure to store, to be retried; everything
// else that keeps a request out is final.
func (s *Server) consumeHelpRequest(ctx context.Context, res proto.AgentActionResult) error {
	drop := func(why string) error {
		s.logger.Warn("discarding help request", "agent_id", res.AgentID, "reason", why)
		return nil
	}
	if res.Help == nil || !helpRequestID.MatchString(res.ActionID) {
		return drop("malformed")
	}
	h := res.Help.Clean()
	if h.Subject == "" || h.Text == "" || !h.Fits() {
		return drop("empty or too long")
	}
	// Known first: a second delivery must not overwrite an item somebody
	// has edited, nor count against the limit.
	ref := res.AgentID + "/" + res.ActionID
	known, err := s.store.TriageItemFiled(ctx, "self_service", ref)
	if err != nil || known {
		return err
	}
	on, err := s.selfServiceHelpEnabled(ctx)
	if err != nil {
		return err
	}
	if !on {
		return drop("turned off")
	}
	n, err := s.store.CountHelpRequests(ctx, res.AgentID, time.Now().Add(-24*time.Hour))
	if err != nil {
		return err
	}
	if n >= helpPerEndpointDay {
		return drop(fmt.Sprintf("%d in a day", n))
	}
	in := triageInput{Source: "self_service", ExternalRef: ref, Title: h.Subject, Description: h.Text,
		Endpoint: triageEndpointRef{AgentID: res.AgentID}}
	if late := time.Since(res.Timestamp); !res.Timestamp.IsZero() && late > helpLateAfter {
		in.Note = "Written on the endpoint at " + res.Timestamp.UTC().Format(time.RFC3339) + " and delivered once it was connected."
	}
	actor := selfServiceHelpActor
	if h.User != "" {
		actor += ":" + h.User
	}
	_, _, err = s.openTriageItem(ctx, in, actor)
	return err
}

// triageItemLabel names an item where its title would leave the queue: the
// audit log, syslog and approval summaries. A Self Service request's title
// is an unknown person's words, so it is named by where it came from.
func triageItemLabel(it store.TriageItem) string {
	if it.Source != "self_service" {
		return it.Title
	}
	return "Self Service request from " + firstNonEmpty(it.Hostname, it.AgentID, "an endpoint")
}

// selfServiceHelpSettings is what GET and PUT /api/selfservice/help carry.
type selfServiceHelpSettings struct {
	// Enabled offers "Get help" in the Self Service window of every
	// endpoint. Off, the form goes and a request already on its way is
	// discarded.
	Enabled bool `json:"enabled"`
}

func (s *Server) handleGetSelfServiceHelp(w http.ResponseWriter, r *http.Request) {
	on, err := s.selfServiceHelpEnabled(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSONResponse(w, selfServiceHelpSettings{Enabled: on})
}

func (s *Server) handleSetSelfServiceHelp(w http.ResponseWriter, r *http.Request) {
	var body selfServiceHelpSettings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&body); err != nil {
		http.Error(w, "invalid request body: "+err.Error(), http.StatusBadRequest)
		return
	}
	value := "on"
	if !body.Enabled {
		value = "off"
	}
	u := auth.CurrentUser(r.Context())
	if err := s.store.SetSetting(r.Context(), settingSelfServiceHelp, value, u.Username); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	s.audit(r.Context(), auditEvent{Action: "selfservice.help_update", Actor: u.Username, Target: "Self Service help requests", Severity: "notice",
		Detail: map[string]any{"enabled": body.Enabled}})
	writeJSONResponse(w, body)
}
