package server

// What a ServiceNow ticket's state means for the item it opened.
//
// The state arrives in the call the business rule already makes. Numbers
// alone do not settle it: they differ by table and by release, and an
// instance can change them. So the label people see is read first, then the
// values ServiceNow ships for that table, then the ticket's active flag.

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// Ticket states, as triage_items.external_state stores them.
const (
	ticketOpen      = "open"
	ticketResolved  = "resolved"
	ticketClosed    = "closed"
	ticketCancelled = "cancelled"
)

// ticketState is a ticket's state in mustra's words. The zero value is a
// ticket whose state was not sent.
type ticketState struct {
	State string
	Label string // as ServiceNow shows it, for the timeline
	At    time.Time
}

// shippedTicketStates are the values ServiceNow documents for the states
// that end a ticket (KB0564465 for incidents, the change state model, and
// TaskStateUtil's inactive states for "", any other table extending task).
// A problem's 3 is "Pending Change", so it needs its own entry; its later
// numbering is left to the label and the active flag.
var shippedTicketStates = map[string]map[string]string{
	"incident":       {"6": ticketResolved, "7": ticketClosed, "8": ticketCancelled},
	"change_request": {"3": ticketClosed, "4": ticketCancelled},
	"problem":        {"4": ticketClosed},
	"":               {"3": ticketClosed, "4": ticketClosed, "7": ticketClosed},
}

// readTicketState works out the state a request describes.
func readTicketState(b createTriageRequest) (ticketState, error) {
	value, label := strings.TrimSpace(b.TicketState), strings.TrimSpace(b.TicketStateLabel)
	if value == "" && label == "" && b.TicketActive == nil {
		return ticketState{}, nil
	}
	t := ticketState{At: time.Now().UTC(), Label: safeTruncate(firstNonEmpty(label, value), 100)}
	if raw := strings.TrimSpace(b.TicketUpdatedAt); raw != "" {
		at, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			at, err = time.Parse("2006-01-02 15:04:05", raw)
		}
		if err != nil {
			return ticketState{}, httpError{http.StatusBadRequest, "ticket_updated_at is a UTC time such as 2026-01-31 14:05:00"}
		}
		// A ServiceNow clock that runs ahead must not outrank what
		// somebody does here a moment later.
		if at.Before(t.At) {
			t.At = at.UTC()
		}
	}
	if t.State = ticketStateFromLabel(label); t.State != "" {
		return t, nil
	}
	states, ok := shippedTicketStates[firstNonEmpty(strings.TrimSpace(b.ExternalTable), "incident")]
	if !ok {
		states = shippedTicketStates[""]
	}
	// An unknown label beside a known number is an instance that reused the
	// number, so the number says nothing.
	if known := states[value]; known != "" && label == "" && (b.TicketActive == nil || !*b.TicketActive || known == ticketResolved) {
		t.State = known
		return t, nil
	}
	if b.TicketActive != nil && !*b.TicketActive {
		t.State = ticketClosed
		return t, nil
	}
	t.State = ticketOpen
	return t, nil
}

// ticketStateFromLabel reads a state's display label, or "" when it is not
// one that ends a ticket.
func ticketStateFromLabel(label string) string {
	l := strings.ToLower(label)
	switch {
	case strings.HasPrefix(l, "canceled"), strings.HasPrefix(l, "cancelled"):
		return ticketCancelled
	case strings.HasPrefix(l, "resolved"):
		return ticketResolved
	case strings.HasPrefix(l, "closed"):
		return ticketClosed
	}
	return ""
}

// applyTicketState moves an item whose ticket has just ended. It only ever
// resolves: a ticket reopened over there is noted, not acted on, and a
// ticket going from resolved to closed is not news, so an item somebody
// reopened here in between stays open. actor is who the API call was made
// as; the timeline names the ticket as the reason.
func (s *Server) applyTicketState(ctx context.Context, it store.TriageItem, t ticketState, actor string) (out store.TriageItem) {
	if t.State == "" {
		return it
	}
	before, changed, err := s.store.SetTriageExternalState(ctx, it.ID, t.State, t.At)
	if err != nil {
		s.logger.Warn("triage: could not record the ticket's state", "item", it.ID, "error", err)
		return it
	}
	if !changed {
		return it
	}
	defer func() {
		if again, err := s.store.GetTriageItem(ctx, it.ID); err == nil && again != nil {
			out = *again
		}
	}()
	ticket := firstNonEmpty(it.ExternalNumber, "the ticket")
	said := fmt.Sprintf("%s is %s in ServiceNow", ticket, t.State)
	if t.Label != "" && !strings.EqualFold(t.Label, t.State) {
		said += fmt.Sprintf(" (%q)", t.Label)
	}
	detail := map[string]any{"from_ticket": t.State, "ticket_was": before}
	ended := before == ticketResolved || before == ticketClosed || before == ticketCancelled
	switch {
	case t.State == ticketOpen:
		if ended {
			s.triageNote(ctx, it.ID, "ticket", actor, fmt.Sprintf("%s was reopened in ServiceNow; this item was not changed", ticket), detail)
		}
		return it
	case ended, it.Status == "resolved":
		s.triageNote(ctx, it.ID, "ticket", actor, said, detail)
		return it
	}
	at, who, from, err := s.store.LastTriageStatusChange(ctx, it.ID)
	if err != nil {
		s.logger.Warn("triage: could not read who moved the item", "item", it.ID, "error", err)
		return it
	}
	// The first state ever sent for a ticket may be an old one: an item
	// somebody had already reopened here stays open.
	if at != nil && (at.After(t.At) || (before == "" && from == "resolved")) {
		s.triageNote(ctx, it.ID, "ticket", actor, fmt.Sprintf("%s; this item was not changed, because %s has moved it since", said, who), detail)
		return it
	}
	next := it
	next.Status, next.ResolvedAt, next.ResolvedBy = "resolved", triageNow(), "ServiceNow"
	ok, err := s.store.UpdateTriageItem(ctx, next, it.Status)
	if err != nil || !ok {
		// Somebody moved it this instant: theirs stands.
		s.triageNote(ctx, it.ID, "ticket", actor, said+"; this item was not changed, because somebody was changing it", detail)
		return it
	}
	detail["from"], detail["to"] = it.Status, "resolved"
	s.triageNote(ctx, it.ID, "status", actor, fmt.Sprintf("%s → %s: %s", triageStatuses[it.Status], triageStatuses["resolved"], said), detail)
	s.audit(ctx, auditEvent{Action: "triage.ticket_state", Actor: actor, Target: triageItemLabel(it), AgentID: it.AgentID, Severity: "info",
		Detail: map[string]any{"item": it.ID, "ticket": firstNonEmpty(it.ExternalNumber, it.ExternalRef), "ticket_state": t.State,
			"from_status": it.Status, "status": "resolved"}})
	return it
}
