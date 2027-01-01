package server

import (
	"encoding/json"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// An approved fix that had nothing to send by then says so, as one that
// needed no approval does. It read "approval approved" for good.
func TestApprovedTriageFixThatSentNothingIsSkipped(t *testing.T) {
	h := newTriageHarness(t)
	u := h.user(auth.PermFleetRead, auth.PermAlertsTriage)
	agent := h.agent("nothing-to-do", "")
	var filed triageItemResponse
	if code := h.call(h.s.handleCreateTriage, u, "POST", "/api/triage/items", `{"title":"it broke","agent_id":"`+agent+`"}`, nil, &filed); code >= 300 {
		t.Fatal(code)
	}
	for _, c := range []struct{ kind, answer, state, outcome, detail string }{
		{"patches", `{"run_id":"run-none","started":[],"failed":{"` + agent + `":"no pending update for vim"}}`, "skipped", "", "no pending update for vim"},
		{"package", `{"run_id":"run-none","targets":0,"skipped":[{"reason":"already installed"}]}`, "skipped", "", "already installed"},
		{"patches", `{"run_id":"run-some","started":["` + agent + `"],"failed":{}}`, "dispatched", "approval_approved", ""},
		// Cut short by the store, it does not say that nothing was sent.
		{"package", `{"run_id":"run-cut","skipped":[{"reason":"elsewhere`, "dispatched", "approval_approved", ""},
	} {
		req := store.ApprovalRequest{ID: idgen.New("apr-"), Module: c.kind, Summary: "x", AgentIDs: []string{agent},
			Method: "POST", Path: "/", Body: json.RawMessage("{}"), RequestedBy: u.Username}
		if err := h.st.CreateApprovalRequest(h.ctx, req); err != nil {
			t.Fatal(err)
		}
		if err := h.st.SetApprovalOutcome(h.ctx, req.ID, "approved", c.answer); err != nil {
			t.Fatal(err)
		}
		fix := store.TriageFix{ID: idgen.New("trf-"), ItemID: filed.Item.ID, Kind: c.kind, Name: "x", AgentID: agent, State: "parked", ApprovalID: req.ID}
		if err := h.st.CreateTriageFix(h.ctx, fix); err != nil {
			t.Fatal(err)
		}
		fixes, err := h.s.triageFixesWithRuns(h.ctx, filed.Item.ID)
		if err != nil {
			t.Fatal(err)
		}
		got := fixes[len(fixes)-1]
		for _, f := range fixes {
			if f.ID == fix.ID {
				got = f
			}
		}
		if got.State != c.state || got.Outcome != c.outcome || c.detail != "" && got.Detail != c.detail {
			t.Errorf("%s %s: state %q, outcome %q, detail %q", c.kind, c.answer, got.State, got.Outcome, got.Detail)
		}
	}
}
