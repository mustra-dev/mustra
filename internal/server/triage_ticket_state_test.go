package server

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
)

func TestReadTicketState(t *testing.T) {
	yes, no := true, false
	for _, c := range []struct {
		name string
		req  createTriageRequest
		want string
	}{
		{"nothing sent", createTriageRequest{}, ""},
		{"incident resolved", createTriageRequest{TicketState: "6"}, ticketResolved},
		{"incident closed", createTriageRequest{TicketState: "7", TicketActive: &no}, ticketClosed},
		{"incident cancelled", createTriageRequest{TicketState: "8"}, ticketCancelled},
		{"incident in progress", createTriageRequest{TicketState: "2", TicketStateLabel: "In Progress", TicketActive: &yes}, ticketOpen},
		{"incident on hold is not a closed task", createTriageRequest{TicketState: "3"}, ticketOpen},
		{"change closed", createTriageRequest{ExternalTable: "change_request", TicketState: "3"}, ticketClosed},
		{"change cancelled", createTriageRequest{ExternalTable: "change_request", TicketState: "4"}, ticketCancelled},
		{"problem pending change", createTriageRequest{ExternalTable: "problem", TicketState: "3"}, ticketOpen},
		{"catalogue task skipped", createTriageRequest{ExternalTable: "sc_task", TicketState: "7"}, ticketClosed},
		{"label wins over the number", createTriageRequest{TicketState: "6", TicketStateLabel: "Awaiting parts", TicketActive: &yes}, ticketOpen},
		{"renumbered", createTriageRequest{TicketState: "106", TicketStateLabel: "Resolved", TicketActive: &yes}, ticketResolved},
		{"closed complete", createTriageRequest{ExternalTable: "sc_task", TicketState: "33", TicketStateLabel: "Closed Complete"}, ticketClosed},
		{"either spelling", createTriageRequest{TicketStateLabel: "CANCELLED"}, ticketCancelled},
		{"not closed", createTriageRequest{TicketStateLabel: "Not closed"}, ticketOpen},
		{"another language, inactive", createTriageRequest{TicketState: "7", TicketStateLabel: "Geschlossen", TicketActive: &no}, ticketClosed},
		{"another language, active", createTriageRequest{TicketState: "2", TicketStateLabel: "In Bearbeitung", TicketActive: &yes}, ticketOpen},
		{"reused closed number on an active ticket", createTriageRequest{TicketState: "7", TicketActive: &yes}, ticketOpen},
	} {
		got, err := readTicketState(c.req)
		if err != nil || got.State != c.want {
			t.Errorf("%s: %q %v, want %q", c.name, got.State, err, c.want)
		}
	}
	at, err := readTicketState(createTriageRequest{TicketState: "6", TicketUpdatedAt: "2026-01-31 14:05:00"})
	if err != nil || !at.At.Equal(time.Date(2026, 1, 31, 14, 5, 0, 0, time.UTC)) {
		t.Errorf("ServiceNow time: %v %v", at.At, err)
	}
	ahead, err := readTicketState(createTriageRequest{TicketState: "6", TicketUpdatedAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	if err != nil || ahead.At.After(time.Now()) {
		t.Errorf("a clock that runs ahead: %v %v", ahead.At, err)
	}
	if _, err := readTicketState(createTriageRequest{TicketState: "6", TicketUpdatedAt: "31.01.2026"}); err == nil {
		t.Error("an unreadable time was accepted")
	}
}

// A ticket that ends in ServiceNow resolves its item, once, and never over
// what somebody did here afterwards.
func TestTicketStateMovesItsItem(t *testing.T) {
	h := newTriageHarness(t)
	op := h.user(auth.PermAlertsTriage, auth.PermFleetRead)
	stamp := func(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339Nano) }
	send := func(ref, extra string) triageItemResponse {
		t.Helper()
		var out triageItemResponse
		body := `{"source":"servicenow","external_ref":"` + ref + `","external_number":"INC0042","title":"Disk full"` + extra + `}`
		if code := h.call(h.s.handleCreateTriage, op, "POST", "/api/triage/items", body, nil, &out); code >= 300 {
			t.Fatalf("send %s: %d", extra, code)
		}
		return out
	}
	move := func(id, status string) {
		t.Helper()
		if code := h.call(h.s.handleUpdateTriage, op, "PUT", "/x", `{"status":"`+status+`"}`, map[string]string{"id": id}, nil); code != 200 {
			t.Fatalf("move to %s: %d", status, code)
		}
	}
	state := func(label string, after time.Duration) string {
		return `,"ticket_state_label":"` + label + `","ticket_updated_at":"` + stamp(after) + `"`
	}
	last := func(id string) (kind, author, body string) {
		t.Helper()
		notes, err := h.st.ListTriageNotes(h.ctx, id)
		if err != nil || len(notes) == 0 {
			t.Fatalf("notes: %v", err)
		}
		n := notes[len(notes)-1]
		if first := notes[0]; first.CreatedAt.After(n.CreatedAt) {
			n = first
		}
		return n.Kind, n.Author, n.Body
	}

	// Worked on here, then resolved over there.
	ref := sysID()
	it := send(ref, state("New", -time.Hour)).Item
	if it.Status != "new" || it.ExternalState != ticketOpen {
		t.Fatalf("new ticket: %+v", it)
	}
	move(it.ID, "in_progress")
	got := send(ref, state("Resolved", 0)).Item
	if got.Status != "resolved" || got.ResolvedBy != "ServiceNow" || got.ResolvedAt == nil || got.ExternalState != ticketResolved {
		t.Fatalf("resolved ticket: %+v", got)
	}
	if kind, _, body := last(it.ID); kind != "status" || !strings.Contains(body, "INC0042 is resolved in ServiceNow") {
		t.Errorf("timeline: %s %q", kind, body)
	}
	if got.SyncState != "" {
		t.Errorf("a change that came from ServiceNow was sent back to it: %q", got.SyncState)
	}
	// Reopened by a person: closing the ticket a week later, and sending
	// the same state again, leave it alone.
	move(it.ID, "in_progress")
	for _, label := range []string{"Resolved", "Closed", "Closed"} {
		if got = send(ref, state(label, 0)).Item; got.Status != "in_progress" {
			t.Fatalf("%s overrode a person: %+v", label, got)
		}
	}
	// Reopened over there: said, not acted on. Resolved again after that:
	// news, so it moves.
	if got = send(ref, state("In Progress", 0)).Item; got.Status != "in_progress" {
		t.Fatalf("reopened ticket: %+v", got)
	}
	if kind, _, body := last(it.ID); kind != "ticket" || !strings.Contains(body, "reopened in ServiceNow") {
		t.Errorf("timeline: %s %q", kind, body)
	}
	if got = send(ref, state("Canceled", 0)).Item; got.Status != "resolved" {
		t.Fatalf("cancelled after being reopened: %+v", got)
	}
	// A resolved item stays resolved when its ticket reopens.
	if got = send(ref, state("New", 0)).Item; got.Status != "resolved" {
		t.Fatalf("a reopened ticket reopened the item: %+v", got)
	}

	// A person moved it after the ticket was closed; the message is late.
	ref = sysID()
	it = send(ref, state("New", -time.Hour)).Item
	move(it.ID, "in_progress")
	if got = send(ref, state("Closed", -time.Minute)).Item; got.Status != "in_progress" {
		t.Fatalf("a late close overrode a person: %+v", got)
	}
	if _, _, body := last(it.ID); !strings.Contains(body, op.Username+" has moved it since") {
		t.Errorf("timeline does not say why it stayed: %q", body)
	}

	// Updates that arrive out of order: the older one does not count.
	ref = sysID()
	send(ref, state("New", -time.Hour))
	send(ref, state("In Progress", -10*time.Minute))
	if got = send(ref, state("Resolved", -20*time.Minute)).Item; got.Status != "new" || got.ExternalState != ticketOpen {
		t.Fatalf("an older update was applied: %+v", got)
	}

	// An item from before states were sent, reopened by somebody: the first
	// state is history.
	ref = sysID()
	it = send(ref, "").Item
	move(it.ID, "resolved")
	move(it.ID, "in_progress")
	if got = send(ref, state("Closed", 0)).Item; got.Status != "in_progress" {
		t.Fatalf("the first state ever sent overrode a reopened item: %+v", got)
	}

	// Rules that send no state keep working, and nobody else can use it.
	ref = sysID()
	if got = send(ref, `,"note":"still broken"`).Item; got.Status != "new" || got.ExternalState != "" {
		t.Errorf("without a state: %+v", got)
	}
	if code := h.call(h.s.handleCreateTriage, op, "POST", "/x", `{"title":"x","ticket_state":"6"}`, nil, nil); code != http.StatusBadRequest {
		t.Errorf("a ticket state on a manual item: %d", code)
	}
	if code := h.call(h.s.handleCreateTriage, op, "POST", "/x", `{"source":"servicenow","external_ref":"`+ref+`","title":"x","ticket_state":"6","ticket_updated_at":"soon"}`, nil, nil); code != http.StatusBadRequest {
		t.Errorf("an unreadable time: %d", code)
	}
}
