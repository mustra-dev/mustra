package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func probeBody(target, group, agent string) string {
	b := map[string]any{"name": "wiki", "kind": "http", "target": target}
	if group != "" {
		b["group_ids"] = []string{group}
	}
	if agent != "" {
		b["agent_ids"] = []string{agent}
	}
	raw, _ := json.Marshal(b)
	return string(raw)
}

func (f *mcpFixture) probe(body string) store.PatchProbe {
	f.t.Helper()
	w := f.route(f.requester, "POST /api/patches/probes", "", body)
	var p store.PatchProbe
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &p) != nil {
		f.t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	f.t.Cleanup(func() { _ = f.st.DeletePatchProbe(context.Background(), p.ID) })
	return p
}

func TestPatchProbeRefusals(t *testing.T) {
	f := newMCPFixture(t)
	for name, c := range map[string]struct{ body, want string }{
		"no targets":     {probeBody("http://localhost/", "", ""), "choose the groups or endpoints"},
		"credentials":    {probeBody("http://a:b@localhost/", "", f.agent), "user name or password"},
		"scheme":         {probeBody("file:///etc/shadow", "", f.agent), "http:// or https://"},
		"unknown group":  {probeBody("http://localhost/", "grp-none", ""), "unknown group"},
		"unknown agent":  {probeBody("http://localhost/", "", "agt-none"), "unknown endpoint"},
		"control":        {`{"name":"a\u0000b","kind":"tcp","target":"localhost:1","agent_ids":["` + f.agent + `"]}`, "control characters"},
		"tcp with text":  {`{"name":"a","kind":"tcp","target":"localhost:1","expect_text":"x","agent_ids":["` + f.agent + `"]}`, "no status or text"},
		"tcp port":       {`{"name":"a","kind":"tcp","target":"localhost:70000","agent_ids":["` + f.agent + `"]}`, "host:port"},
		"tcp without it": {`{"name":"a","kind":"tcp","target":"localhost","agent_ids":["` + f.agent + `"]}`, "host:port"},
	} {
		if w := f.route(f.requester, "POST /api/patches/probes", "", c.body); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	reader := f.user(auth.PermFleetRead)
	if w := f.route(reader, "POST /api/patches/probes", "", probeBody("http://localhost/", "", f.agent)); w.Code != http.StatusForbidden {
		t.Errorf("without patches.manage: %d", w.Code)
	}

	// Somebody limited to one group cannot put a probe on another endpoint,
	// nor take over or delete one that is there.
	mine := f.online("probe-mine")
	scoped := f.scopedUser(f.staticGroup(mine), auth.PermFleetRead, auth.PermPatchesManage)
	if w := f.route(scoped, "POST /api/patches/probes", "", probeBody("http://localhost/", "", f.agent)); w.Code != http.StatusForbidden {
		t.Errorf("out of reach: %d %s", w.Code, w.Body)
	}
	p := f.probe(probeBody("http://localhost/", "", f.agent))
	if w := f.route(scoped, "PUT /api/patches/probes/{id}", p.ID, probeBody("http://localhost/", "", mine)); w.Code != http.StatusForbidden {
		t.Errorf("taking over: %d %s", w.Code, w.Body)
	}
	if w := f.route(scoped, "DELETE /api/patches/probes/{id}", p.ID, ""); w.Code != http.StatusForbidden {
		t.Errorf("deleting: %d %s", w.Code, w.Body)
	}
}

// A probe reaches its endpoints and its groups' members, and nobody once
// the group is gone.
func TestPatchProbeTargets(t *testing.T) {
	f := newMCPFixture(t)
	other := f.online("probe-other")
	group := f.staticGroup(other)
	byGroup := f.probe(probeBody("http://localhost:1/", group, ""))
	f.probe(probeBody("http://localhost:2/", "", f.agent))
	targets := func(id string) (out []string) {
		probes, err := f.s.patchProbesFor(f.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range probes {
			out = append(out, p.Target)
		}
		return out
	}
	if got := targets(other); len(got) != 1 || got[0] != "http://localhost:1/" {
		t.Fatalf("group member: %v", got)
	}
	if got := targets(f.agent); len(got) != 1 || got[0] != "http://localhost:2/" {
		t.Fatalf("named endpoint: %v", got)
	}
	if _, _, err := f.st.DeleteComputerGroupAndOrphans(f.ctx, group); err != nil {
		t.Fatal(err)
	}
	if got := append(targets(other), targets(f.agent)...); len(got) != 1 {
		t.Fatalf("after the group was deleted: %v", got)
	}
	w := f.route(f.requester, "GET /api/patches/probes", "", "")
	var list listPatchProbesResponse
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	for _, p := range list.Probes {
		if p.ID == byGroup.ID && (p.Endpoints != 0 || p.GroupsDeleted != 1) {
			t.Fatalf("listed as %+v", p)
		}
	}
}

// The job carries the probes, and a result without any for them reads as
// not checked.
func TestPatchJobCarriesProbes(t *testing.T) {
	f := newMCPFixture(t)
	p := f.probe(probeBody("http://localhost:8080/health", "", f.agent))
	var sent proto.AgentCommand
	f.s.agentRequest = func(_ context.Context, _ string, payload []byte) ([]byte, error) {
		_ = json.Unmarshal(payload, &sent)
		return json.Marshal(proto.AgentCommandResult{OK: true})
	}
	run := func(version string) store.AgentAction {
		act := store.AgentAction{ID: idgen.New("act-"), RunID: idgen.New("run-"), AgentID: f.agent, Kind: "patch_apply", Summary: "t"}
		if err := f.st.StartAgentAction(f.ctx, act); err != nil {
			t.Fatal(err)
		}
		if ok, why := f.s.dispatchPatchApply(f.ctx, store.AgentRecord{AgentID: f.agent, OS: "linux", AgentVersion: version}, act.RunID, act.ID, patchRestart{}, nil); !ok {
			t.Fatal(why)
		}
		return act
	}
	act := run("1.9.0")
	if len(sent.Probes) != 1 || sent.Probes[0].ID != p.ID || sent.Probes[0].AllowRemote {
		t.Fatalf("sent %+v", sent.Probes)
	}
	if err := f.st.UpsertOnRegister(f.ctx, f.agent, proto.AgentInfo{Hostname: f.host, OS: "linux", Version: "1.9.0"}); err != nil {
		t.Fatal(err)
	}
	res := proto.AgentActionResult{AgentID: f.agent, ActionID: act.ID, Kind: "patch_apply", OK: true, Health: &proto.PatchHealth{Checked: true}, Timestamp: time.Now()}
	if note := f.s.uncheckedProbesNote(f.ctx, res); !strings.Contains(note, "1 not checked, agent 1.9.0 does not run them") {
		t.Fatalf("an older agent's silence read as %q", note)
	}
	res.Health = nil
	if note := f.s.uncheckedProbesNote(f.ctx, res); !strings.Contains(note, "not checked") {
		t.Fatalf("no health block: %q", note)
	}
	res.Health = &proto.PatchHealth{Probes: []proto.PatchProbeResult{{ID: p.ID, State: proto.PatchProbePassed}}}
	if note := f.s.uncheckedProbesNote(f.ctx, res); note != "" {
		t.Fatalf("a checked job says %q", note)
	}
}

func TestPatchHealthStatusCountsRegressedProbes(t *testing.T) {
	for state, want := range map[string]string{proto.PatchProbeRegressed: "degraded", proto.PatchProbeFailing: "failed", proto.PatchProbeUnchecked: "failed"} {
		res := proto.AgentActionResult{Health: &proto.PatchHealth{Probes: []proto.PatchProbeResult{{State: state}}}}
		if got := patchHealthStatus(res, "failed"); got != want {
			t.Errorf("%s: %s, want %s", state, got, want)
		}
	}
}
