package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// quarantineAgent answers commands as an agent would, and records them.
type quarantineAgent struct {
	mu    sync.Mutex
	reply func(cmd proto.AgentCommand) (proto.AgentCommandResult, error)
	sent  []proto.AgentCommand
}

func (q *quarantineAgent) request(_ context.Context, _ string, payload []byte) ([]byte, error) {
	var cmd proto.AgentCommand
	if err := json.Unmarshal(payload, &cmd); err != nil {
		return nil, err
	}
	q.mu.Lock()
	q.sent = append(q.sent, cmd)
	reply := q.reply
	q.mu.Unlock()
	res, err := reply(cmd)
	if err != nil {
		return nil, err
	}
	return json.Marshal(res)
}

func (q *quarantineAgent) last() proto.AgentCommand {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.sent[len(q.sent)-1]
}

// Quarantine end to end on the server: only threats.quarantine may change
// it, a reason is required, each state moves only on its own operation's
// result, an old agent shows as unsupported rather than hanging, and a
// failure is recorded as one.
func TestQuarantineAPIStateTransitions(t *testing.T) {
	f := newMCPFixture(t)
	agent := &quarantineAgent{reply: func(cmd proto.AgentCommand) (proto.AgentCommandResult, error) {
		return proto.AgentCommandResult{OK: true, Output: "started"}, nil
	}}
	f.s.agentRequest = agent.request
	handlers := map[string]http.Handler{}
	for _, e := range f.s.routeLog.entries {
		handlers[e.Pattern] = e.Handler
	}
	responder := f.user(auth.PermFleetRead, auth.PermThreatsQuarantine)
	deployer := f.user(auth.PermFleetRead, auth.PermDeployManage)
	reader := f.user(auth.PermFleetRead)

	do := func(u *store.User, pattern, body string) *httptest.ResponseRecorder {
		t.Helper()
		method, path, _ := strings.Cut(pattern, " ")
		h := handlers[pattern]
		if h == nil {
			t.Fatalf("%s is not registered", pattern)
		}
		r := httptest.NewRequest(method, strings.ReplaceAll(path, "{id}", f.agent), strings.NewReader(body))
		r.SetPathValue("id", f.agent)
		r = r.WithContext(auth.WithUser(r.Context(), u))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	const quarantine, release = "POST /api/agents/{id}/quarantine", "POST /api/agents/{id}/quarantine/release"
	state := func() *store.EndpointQuarantine {
		t.Helper()
		q, err := f.st.GetEndpointQuarantine(f.ctx, f.agent)
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	result := func(cmd proto.AgentCommand, ok bool, rep proto.QuarantineReport, detail string) {
		t.Helper()
		if err := f.s.consumeQuarantineResult(f.ctx, proto.AgentActionResult{AgentID: f.agent, RunID: cmd.RunID, ActionID: cmd.ActionID,
			Kind: proto.KindQuarantine, OK: ok, Detail: detail, Quarantine: &rep}); err != nil {
			t.Fatal(err)
		}
	}
	actionStatus := func(id string) string {
		t.Helper()
		acts, err := f.st.ListAgentActions(f.ctx, f.agent, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range acts {
			if a.ID == id {
				return a.Status
			}
		}
		return ""
	}

	// Permission: deploy.manage is not enough, and reading is not changing.
	if w := do(deployer, quarantine, `{"reason":"x"}`); w.Code != http.StatusForbidden {
		t.Fatalf("deploy.manage quarantined: %d %s", w.Code, w.Body)
	}
	if w := do(reader, release, `{"reason":"x"}`); w.Code != http.StatusForbidden {
		t.Fatalf("fleet.read released: %d %s", w.Code, w.Body)
	}
	if len(agent.sent) != 0 || state() != nil {
		t.Fatal("a refused request reached the agent or the state")
	}
	// Validation before anything is recorded or sent.
	for body, want := range map[string]string{
		`{"reason":"  "}`: "reason is required",
		`{"reason":"x","allow":[{"cidr":"0.0.0.0/0"}]}`:             "every address",
		`{"reason":"x","allow":[{"cidr":"10.0.0.1","port":99999}]}`: "port",
	} {
		if w := do(responder, quarantine, body); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	if w := do(responder, release, `{"reason":"x"}`); w.Code != http.StatusConflict {
		t.Errorf("released a never-quarantined endpoint: %d %s", w.Code, w.Body)
	}

	// An agent from before quarantine: unsupported, not hanging.
	agent.reply = func(cmd proto.AgentCommand) (proto.AgentCommandResult, error) {
		return proto.AgentCommandResult{OK: false, Error: "unknown command: " + cmd.Cmd}, nil
	}
	if w := do(responder, quarantine, `{"reason":"INC-1"}`); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("old agent: %d %s", w.Code, w.Body)
	}
	if q := state(); q.State != store.QuarantineUnsupported || !strings.Contains(q.Detail, "agent version") {
		t.Fatalf("old agent state %+v", q)
	}
	if got := actionStatus(agent.last().ActionID); got != "failed" {
		t.Errorf("old agent action %q", got)
	}

	// No answer at all: failed, and said to be not isolated.
	agent.reply = func(proto.AgentCommand) (proto.AgentCommandResult, error) {
		return proto.AgentCommandResult{}, errors.New("timeout")
	}
	if w := do(responder, quarantine, `{"reason":"INC-1"}`); w.Code != http.StatusGatewayTimeout {
		t.Fatalf("no answer: %d %s", w.Code, w.Body)
	}
	if q := state(); q.State != store.QuarantineFailed || !strings.Contains(q.Detail, "not quarantined") {
		t.Fatalf("no-answer state %+v", q)
	}

	// Started: quarantining, with the exceptions sent normalised.
	agent.reply = func(proto.AgentCommand) (proto.AgentCommandResult, error) {
		return proto.AgentCommandResult{OK: true, Output: "quarantine started"}, nil
	}
	w := do(responder, quarantine, `{"reason":"INC-2041 dropper","allow":[{"cidr":"198.51.100.20","port":3389,"protocol":"TCP"}]}`)
	if w.Code != http.StatusAccepted {
		t.Fatalf("quarantine: %d %s", w.Code, w.Body)
	}
	apply := agent.last()
	if apply.Cmd != proto.CmdQuarantine || apply.RunID == "" || apply.ActionID == "" || apply.Quarantine == nil ||
		apply.Quarantine.Allow[0].CIDR != "198.51.100.20/32" || apply.Quarantine.Allow[0].Protocol != "tcp" {
		t.Fatalf("command sent %+v", apply)
	}
	q := state()
	if q.State != store.QuarantineQuarantining || q.Reason != "INC-2041 dropper" || q.RequestedBy != responder.Username || q.ActionID != apply.ActionID {
		t.Fatalf("after start %+v", q)
	}
	// One change at a time.
	if w := do(responder, quarantine, `{"reason":"again"}`); w.Code != http.StatusConflict {
		t.Errorf("second quarantine while one runs: %d %s", w.Code, w.Body)
	}

	// The agent verified it: quarantined, with what it kept.
	result(apply, true, proto.QuarantineReport{Op: "apply", Active: true, Backend: "nftables", Kept: []string{"broker 203.0.113.10:4222"}}, "Quarantined")
	q = state()
	if q.State != store.QuarantineQuarantined || q.Backend != "nftables" || len(q.Kept) != 1 || q.QuarantinedAt == nil {
		t.Fatalf("after result %+v", q)
	}
	if got := actionStatus(apply.ActionID); got != "succeeded" {
		t.Errorf("apply action %q", got)
	}
	list, err := f.st.ListEndpointQuarantines(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range list {
		found = found || (e.AgentID == f.agent && e.Hostname == f.host)
	}
	if !found {
		t.Error("the quarantined endpoint is not listed")
	}
	if w := do(reader, "GET /api/agents/{id}/quarantine", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"state":"quarantined"`) {
		t.Errorf("read state: %d %s", w.Code, w.Body)
	}
	if w := do(responder, quarantine, `{"reason":"again"}`); w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "already quarantined") {
		t.Errorf("quarantine while quarantined: %d %s", w.Code, w.Body)
	}
	// A boot re-apply that failed moves the state; the action stays closed.
	result(apply, false, proto.QuarantineReport{Op: "reapply", Active: false}, "re-applying failed")
	if q := state(); q.State != store.QuarantineFailed {
		t.Errorf("after a failed re-apply %+v", q)
	}
	if got := actionStatus(apply.ActionID); got != "succeeded" {
		t.Errorf("a boot report reopened the apply action: %q", got)
	}
	result(apply, true, proto.QuarantineReport{Op: "reapply", Active: true}, "re-applied")

	// Release.
	if w := do(responder, release, `{"reason":"INC-2041 closed"}`); w.Code != http.StatusAccepted {
		t.Fatalf("release: %d %s", w.Code, w.Body)
	}
	rel := agent.last()
	if rel.Cmd != proto.CmdQuarantineRelease || rel.Quarantine != nil {
		t.Fatalf("release command %+v", rel)
	}
	// A late report from the superseded apply changes nothing.
	result(apply, true, proto.QuarantineReport{Op: "reapply", Active: true}, "late")
	if q := state(); q.State != store.QuarantineReleasing || q.Allow[0].Port != 3389 {
		t.Fatalf("a stale result moved the state, or release lost the exceptions: %+v", q)
	}
	// A release that fails leaves the endpoint marked as possibly isolated.
	result(rel, false, proto.QuarantineReport{Op: "release", Active: true}, "nft: busy")
	if q := state(); q.State != store.QuarantineReleaseFailed {
		t.Fatalf("after a failed release %+v", q)
	}
	if w := do(responder, quarantine, `{"reason":"again"}`); w.Code != http.StatusConflict {
		t.Errorf("quarantine after a failed release: %d %s", w.Code, w.Body)
	}
	if w := do(responder, release, `{"reason":"retry"}`); w.Code != http.StatusAccepted {
		t.Fatalf("release retry: %d %s", w.Code, w.Body)
	}
	rel = agent.last()
	result(rel, true, proto.QuarantineReport{Op: "release", Active: false}, "Released")
	if q := state(); q.State != store.QuarantineReleased {
		t.Fatalf("after release %+v", q)
	}
	list, _ = f.st.ListEndpointQuarantines(f.ctx)
	for _, e := range list {
		if e.AgentID == f.agent {
			t.Error("a released endpoint is still listed")
		}
	}

	// An apply the agent rolled back is a failure, and not isolated.
	if w := do(responder, quarantine, `{"reason":"INC-3"}`); w.Code != http.StatusAccepted {
		t.Fatalf("re-quarantine: %d %s", w.Code, w.Body)
	}
	result(agent.last(), false, proto.QuarantineReport{Op: "apply", RolledBack: true}, "rolled back")
	if q := state(); q.State != store.QuarantineFailed || q.Detail != "rolled back" {
		t.Fatalf("after rollback %+v", q)
	}

	// Each request was audited with its reason.
	var reasons []string
	for _, action := range []string{"threats.quarantine", "threats.quarantine_release"} {
		events, err := f.st.ListAuditEvents(f.ctx, action, responder.Username, "", 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if e.AgentID == f.agent && e.Target == f.host {
				reasons = append(reasons, e.Detail)
			}
		}
	}
	if joined := strings.Join(reasons, "\n"); !strings.Contains(joined, "INC-2041 dropper") || !strings.Contains(joined, "INC-2041 closed") {
		t.Errorf("audit details %q", joined)
	}
}
