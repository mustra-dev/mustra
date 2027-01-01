package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// An empty answer about a policy or an endpoint that does not exist reads as
// "no drift" and "no containers".
func TestMCPUnknownNamesAreNotEmptyAnswers(t *testing.T) {
	f := newMCPFixture(t)
	var drift mcpEnforceDrift
	if e := f.ask("list_enforce_drift", `{"policy":"no such policy"}`, &drift); !strings.Contains(e, "no Enforce policy") {
		t.Errorf("unknown policy: %q %+v", e, drift)
	}
	name := idgen.New("SSH-")
	p := store.EnforcePolicy{ID: idgen.New("enf-"), Name: name, Mode: "report", CreatedBy: "t"}
	if err := f.st.UpsertEnforcePolicy(f.ctx, p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteEnforcePolicy(context.Background(), p.ID) })
	for _, by := range []string{p.ID, name, strings.ToUpper(name)} {
		if e := f.ask("list_enforce_drift", `{"policy":"`+by+`"}`, &drift); e != "" {
			t.Errorf("%s: %s", by, e)
		}
	}
	var containers mcpContainers
	for _, args := range []string{`{"hostname":"no-such-host"}`, `{"agent_id":"agt-none"}`} {
		if e := f.ask("list_containers", args, &containers); !strings.Contains(e, "no endpoint matches") {
			t.Errorf("%s: %q", args, e)
		}
	}
	for _, args := range []string{`{}`, `{"hostname":"` + strings.ToUpper(f.host) + `"}`, `{"agent_id":"` + f.agent + `"}`} {
		if e := f.ask("list_containers", args, &containers); e != "" {
			t.Errorf("%s: %s", args, e)
		}
	}
}

// A run is "no response" and its endpoints are "no_response"; a model uses
// the one spelling it was told for both.
func TestMCPDeploymentStatusSpelling(t *testing.T) {
	f := newMCPFixture(t)
	run := idgen.New("run-")
	if err := f.st.RecordPatchJobRun(f.ctx, store.PatchJobRun{ID: run, ScheduleName: "spelling", StartedAt: time.Now(), TriggeredBy: "t"}); err != nil {
		t.Fatal(err)
	}
	act := idgen.New("act-")
	if err := f.st.StartAgentAction(f.ctx, store.AgentAction{ID: act, AgentID: f.agent, RunID: run, Kind: "patch", RequestedBy: "t"}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.FinishAgentAction(f.ctx, f.agent, act, "no_response", "offline"); err != nil {
		t.Fatal(err)
	}
	for _, status := range []string{"no response", "no_response"} {
		var one mcpDeployment
		if e := f.ask("get_deployment", `{"id":"`+run+`","status":"`+status+`"}`, &one); e != "" || one.Total != 1 {
			t.Errorf("get_deployment %q: %s %d devices", status, e, one.Total)
		}
		var list mcpDeploymentList
		if e := f.ask("list_deployments", `{"status":"`+status+`","limit":1000}`, &list); e != "" || list.Total < 1 {
			t.Errorf("list_deployments %q: %s %d runs", status, e, list.Total)
		}
	}
	if deviceUrgency("no_response") != deviceUrgency("timed_out") {
		t.Error("an endpoint that did not answer is listed among those still at work")
	}
}
