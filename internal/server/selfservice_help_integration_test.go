package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func helpResult(agent string, n int, h proto.HelpRequest) proto.AgentActionResult {
	return proto.AgentActionResult{AgentID: agent, ActionID: fmt.Sprintf("help-%032x", n), Kind: proto.KindHelpRequest, OK: true,
		Timestamp: time.Now(), Help: &h}
}

func (f *mcpFixture) helpItems(agent string) []store.TriageItem {
	f.t.Helper()
	items, err := f.st.HelpRequestItems(f.ctx, agent, 100)
	if err != nil {
		f.t.Fatal(err)
	}
	return items
}

func (f *mcpFixture) sendHelp(res proto.AgentActionResult) {
	f.t.Helper()
	if err := f.s.consumeHelpRequest(f.ctx, res); err != nil {
		f.t.Fatal(err)
	}
}

func TestHelpRequestFilesOneItem(t *testing.T) {
	f := newMCPFixture(t)
	other := f.online("help-other")
	h := proto.HelpRequest{Subject: "Printer <b>\u202ejammed\nnow", Text: "It\u0000 says " + other, User: "jo\nadmin"}
	res := helpResult(f.agent, 1, h)
	f.sendHelp(res)
	items := f.helpItems(f.agent)
	if len(items) != 1 {
		t.Fatalf("filed %d", len(items))
	}
	it := items[0]
	if it.AgentID != f.agent || it.Source != "self_service" || it.Title != "Printer <b>jammed now" || it.Description != "It says "+other || it.CreatedBy != "self-service:jo admin" {
		t.Fatalf("filed %+v", it)
	}

	// An operator's edit survives a second delivery.
	it.Title, it.Status = "Printer on floor 2", "in_progress"
	if ok, err := f.st.UpdateTriageItem(f.ctx, it, "new"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	f.sendHelp(res)
	if again := f.helpItems(f.agent); len(again) != 1 || again[0].Title != "Printer on floor 2" {
		t.Fatalf("a second delivery left %+v", again)
	}

	// The same ID from another endpoint is another request, and neither
	// sees the other's.
	f.sendHelp(helpResult(other, 1, h))
	if got := f.helpItems(other); len(got) != 1 || got[0].AgentID != other {
		t.Fatalf("other endpoint: %+v", got)
	}
	var reply proto.SelfServiceReply
	f.s.selfServiceHelpReply(f.ctx, f.agent, &reply)
	if reply.Help == nil || !reply.Help.Enabled || len(reply.Help.Requests) != 1 ||
		reply.Help.Requests[0] != (proto.HelpRequestStatus{ID: res.ActionID, Status: "in_progress"}) {
		t.Fatalf("state reply %+v", reply.Help)
	}

	// The person's words stay in the queue.
	rows, err := f.st.ListAuditEvents(f.ctx, "triage.create", "", "", 500)
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	for _, r := range rows {
		if strings.Contains(r.Target+r.Detail, "jammed") {
			t.Errorf("the audit log repeats the request: %+v", r)
		}
		seen = seen || r.Target == "Self Service request from "+f.host
	}
	if !seen {
		t.Error("the request is not in the audit log")
	}
}

func TestHelpRequestRefusals(t *testing.T) {
	f := newMCPFixture(t)
	good := proto.HelpRequest{Subject: "x", Text: "y"}
	noID := helpResult(f.agent, 1, good)
	noID.ActionID = "act-1"
	noHelp := helpResult(f.agent, 2, good)
	noHelp.Help = nil
	for name, res := range map[string]proto.AgentActionResult{
		"no request id": noID, "no request": noHelp,
		"empty":        helpResult(f.agent, 3, proto.HelpRequest{Subject: "\u0007", Text: "y"}),
		"long subject": helpResult(f.agent, 4, proto.HelpRequest{Subject: strings.Repeat("a", proto.MaxHelpSubject+1), Text: "y"}),
		"long text":    helpResult(f.agent, 5, proto.HelpRequest{Subject: "x", Text: strings.Repeat("a", proto.MaxHelpText+1)}),
		"long user":    helpResult(f.agent, 6, proto.HelpRequest{Subject: "x", Text: "y", User: strings.Repeat("a", proto.MaxHelpUser+1)}),
	} {
		f.sendHelp(res)
		if n := len(f.helpItems(f.agent)); n != 0 {
			t.Fatalf("%s was filed", name)
		}
	}
	for i := range helpPerEndpointDay + 5 {
		f.sendHelp(helpResult(f.agent, 100+i, good))
	}
	if n := len(f.helpItems(f.agent)); n != helpPerEndpointDay {
		t.Fatalf("%d filed in a day, want %d", n, helpPerEndpointDay)
	}
}

func TestHelpRequestsCanBeTurnedOff(t *testing.T) {
	f := newMCPFixture(t)
	t.Cleanup(func() { _ = f.st.SetSetting(f.ctx, settingSelfServiceHelp, "", "test") })
	const set = "PUT /api/selfservice/help"
	if w := f.route(f.user(auth.PermFleetRead), set, "", `{"enabled":false}`); w.Code != http.StatusForbidden {
		t.Fatalf("without deploy.manage: %d", w.Code)
	}
	if w := f.route(f.requester, set, "", `{"enabled":false}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	f.sendHelp(helpResult(f.agent, 1, proto.HelpRequest{Subject: "x", Text: "y"}))
	if n := len(f.helpItems(f.agent)); n != 0 {
		t.Fatal("filed while turned off")
	}
	var reply proto.SelfServiceReply
	if f.s.selfServiceHelpReply(f.ctx, f.agent, &reply); reply.Help == nil || reply.Help.Enabled {
		t.Fatalf("state reply %+v", reply.Help)
	}
	if w := f.route(f.requester, set, "", `{"enabled":true}`); w.Code != http.StatusOK {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	f.sendHelp(helpResult(f.agent, 1, proto.HelpRequest{Subject: "x", Text: "y"}))
	if n := len(f.helpItems(f.agent)); n != 1 {
		t.Fatalf("%d filed once it was back on", n)
	}
}

// Written days ago and delivered now, the item says so.
func TestLateHelpRequestSaysWhenItWasWritten(t *testing.T) {
	f := newMCPFixture(t)
	res := helpResult(f.agent, 1, proto.HelpRequest{Subject: "x", Text: "y"})
	res.Timestamp = time.Now().Add(-48 * time.Hour)
	f.sendHelp(res)
	notes, err := f.st.ListTriageNotes(f.ctx, f.helpItems(f.agent)[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range notes {
		if strings.Contains(n.Body, "Written on the endpoint at "+res.Timestamp.UTC().Format(time.RFC3339)) {
			return
		}
	}
	t.Fatalf("notes %+v", notes)
}
