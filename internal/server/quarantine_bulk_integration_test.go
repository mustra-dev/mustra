package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Bulk quarantine and the playbook step: the bulk route needs
// threats.quarantine and named endpoints, reports each endpoint on its
// own under one run; a quarantine step needs threats.quarantine to save
// and run, never runs unattended, and waits for the endpoint's outcome.
func TestQuarantineBulkAndPlaybookStep(t *testing.T) {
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
	author := f.user(auth.PermFleetRead, auth.PermDeployManage, auth.PermThreatsQuarantine)
	deployer := f.user(auth.PermFleetRead, auth.PermDeployManage)
	do := func(u *store.User, pattern, id, body string) *httptest.ResponseRecorder {
		t.Helper()
		method, path, _ := strings.Cut(pattern, " ")
		h := handlers[pattern]
		if h == nil {
			t.Fatalf("%s is not registered", pattern)
		}
		r := httptest.NewRequest(method, strings.ReplaceAll(path, "{id}", id), strings.NewReader(body))
		if id != "" {
			r.SetPathValue("id", id)
		}
		r = r.WithContext(auth.WithUser(r.Context(), u))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	const bulk = "POST /api/quarantine/bulk"

	// Permission, and never "every endpoint".
	if w := do(deployer, bulk, "", `{"agent_ids":["`+f.agent+`"],"action":"quarantine","reason":"x"}`); w.Code != http.StatusForbidden {
		t.Fatalf("deploy.manage bulk-quarantined: %d %s", w.Code, w.Body)
	}
	for body, want := range map[string]int{
		`{"agent_ids":[],"action":"quarantine","reason":"x"}`:                                              http.StatusBadRequest,
		`{"action":"quarantine","reason":"x"}`:                                                             http.StatusBadRequest,
		`{"agent_ids":["` + f.agent + `"],"action":"isolate","reason":"x"}`:                                http.StatusBadRequest,
		`{"agent_ids":["` + f.agent + `"],"action":"quarantine","reason":" "}`:                             http.StatusBadRequest,
		`{"agent_ids":["` + f.agent + `"],"action":"release","reason":"x","allow":[{"cidr":"192.0.2.1"}]}`: http.StatusBadRequest,
	} {
		if w := do(responder, bulk, "", body); w.Code != want {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	if len(agent.sent) != 0 {
		t.Fatal("a refused bulk request reached an agent")
	}

	// One real endpoint and one unknown id: each answered on its own,
	// both under one run.
	w := do(responder, bulk, "", `{"agent_ids":["`+f.agent+`","agt-not-there"," `+f.agent+`"],"action":"quarantine","reason":"INC-7 containment"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("bulk: %d %s", w.Code, w.Body)
	}
	var out quarantineBulkResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Started != 1 || out.Failed != 1 || len(out.Results) != 2 || out.RunID == "" {
		t.Fatalf("bulk result %+v", out)
	}
	if !out.Results[0].OK || out.Results[0].State != store.QuarantineQuarantining || out.Results[1].OK || !strings.Contains(out.Results[1].Error, "inventory") {
		t.Fatalf("per-endpoint results %+v", out.Results)
	}
	sent := agent.last()
	if sent.RunID != out.RunID || sent.Cmd != proto.CmdQuarantine {
		t.Fatalf("command %+v not under run %s", sent, out.RunID)
	}
	if err := f.s.consumeQuarantineResult(f.ctx, proto.AgentActionResult{AgentID: f.agent, RunID: sent.RunID, ActionID: sent.ActionID,
		Kind: proto.KindQuarantine, OK: true, Quarantine: &proto.QuarantineReport{Op: "apply", Active: true, Backend: "nftables"}}); err != nil {
		t.Fatal(err)
	}

	// Playbooks: saving a quarantine step needs threats.quarantine, and
	// such a playbook takes no schedule and no trigger.
	step := `{"kind":"quarantine","operation":"release","quarantine_reason":"verified clean","run_if":"always","on_failure":"stop"}`
	if w := do(deployer, "POST /api/playbooks", "", `{"name":"contain","steps":[`+step+`]}`); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "threats.quarantine") {
		t.Fatalf("deploy.manage saved a quarantine step: %d %s", w.Code, w.Body)
	}
	if w := do(author, "POST /api/playbooks", "", `{"name":"contain","schedule_kind":"daily","time_of_day":"03:00","steps":[`+step+`]}`); w.Code != http.StatusBadRequest {
		t.Fatalf("scheduled quarantine playbook saved: %d %s", w.Code, w.Body)
	}
	w = do(author, "POST /api/playbooks", "", `{"name":"contain-`+f.host+`","steps":[`+step+`]}`)
	if w.Code != http.StatusOK && w.Code != http.StatusCreated {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	var saved struct {
		ID       string `json:"id"`
		Playbook struct {
			ID string `json:"id"`
		} `json:"playbook"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &saved)
	pbID := firstNonEmptyString(saved.ID, saved.Playbook.ID)
	if pbID == "" {
		t.Fatalf("no playbook id in %s", w.Body)
	}
	t.Cleanup(func() { _ = f.st.DeletePlaybook(f.ctx, pbID) })
	if w := do(author, "POST /api/playbook-triggers", "", `{"playbook_id":"`+pbID+`","kind":"event","enabled":true,"severity":"critical"}`); w.Code != http.StatusBadRequest {
		t.Fatalf("trigger on a quarantine playbook: %d %s", w.Code, w.Body)
	}
	pb, err := f.st.GetPlaybook(f.ctx, pbID)
	if err != nil || pb == nil {
		t.Fatal(err)
	}
	if unattendedPlaybookAllowed(*pb) == nil {
		t.Fatal("a quarantine playbook may run unattended")
	}
	if w := do(deployer, "POST /api/playbooks/{id}/run", pbID, ``); w.Code != http.StatusForbidden {
		t.Fatalf("deploy.manage ran a quarantine playbook: %d %s", w.Code, w.Body)
	}

	// The step itself: release the quarantined endpoint and wait for the
	// agent's outcome.
	go func() {
		cmd := agent.last()
		for deadline := time.Now().Add(time.Minute); cmd.Cmd != proto.CmdQuarantineRelease && time.Now().Before(deadline); cmd = agent.last() {
			time.Sleep(20 * time.Millisecond)
		}
		_ = f.s.consumeQuarantineResult(f.ctx, proto.AgentActionResult{AgentID: f.agent, RunID: cmd.RunID, ActionID: cmd.ActionID,
			Kind: proto.KindQuarantine, OK: true, Quarantine: &proto.QuarantineReport{Op: "release"}})
	}()
	status, detail := f.s.stepQuarantine(f.ctx, "run-step-test", playbookStep{Kind: "quarantine", Operation: "release", Name: "Release"},
		store.AgentRecord{AgentID: f.agent, Hostname: f.host}, author.Username)
	if status != "succeeded" || detail != "released" {
		t.Fatalf("release step: %s %s", status, detail)
	}
	if c := agent.last(); c.Cmd != proto.CmdQuarantineRelease || c.RunID != "run-step-test" {
		t.Fatalf("step sent %+v", c)
	}
	// Already released: done, nothing sent.
	n := len(agent.sent)
	if status, detail := f.s.stepQuarantine(f.ctx, "run-step-test", playbookStep{Kind: "quarantine", Operation: "release"},
		store.AgentRecord{AgentID: f.agent}, author.Username); status != "succeeded" || len(agent.sent) != n {
		t.Fatalf("second release: %s %s, sent %d", status, detail, len(agent.sent)-n)
	}
}
