package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// enforceQuarantineFixture answers run_enforce with result and accepts a
// quarantine, counting them.
type enforceQuarantineFixture struct {
	*mcpFixture
	author *store.User
	result proto.EnforceResult
	sent   *yaraAgents
}

func newEnforceQuarantineFixture(t *testing.T) *enforceQuarantineFixture {
	f := &enforceQuarantineFixture{mcpFixture: newMCPFixture(t)}
	f.s.runs = newInflight()
	f.author = f.user(auth.PermFleetRead, auth.PermDeployManage, auth.PermThreatsQuarantine)
	f.result = proto.EnforceResult{SettingID: "set-1", State: "failed", Detail: "still wrong"}
	f.sent = &yaraAgents{quarantineAgent: quarantineAgent{reply: func(cmd proto.AgentCommand) (proto.AgentCommandResult, error) {
		if cmd.Cmd == "run_enforce" {
			return proto.AgentCommandResult{OK: true, Enforced: []proto.EnforceResult{f.result}}, nil
		}
		return proto.AgentCommandResult{OK: true}, nil
	}}}
	f.s.agentRequest = f.sent.request
	f.current(f.agent)
	return f
}

// current makes an endpoint report what an up-to-date agent does.
func (f *enforceQuarantineFixture) current(id string) string {
	f.t.Helper()
	if err := f.st.RecordFacts(f.ctx, proto.Facts{AgentID: id, OS: "linux", Hostname: idgen.New("enfq-host-"), Settings: &proto.AgentSettings{ProtectsBroker: true}}); err != nil {
		f.t.Fatal(err)
	}
	return id
}

func enforceBody(name, group, mode, quarantine string) string {
	if quarantine != "" {
		quarantine = `,"quarantine":` + quarantine
	}
	return `{"name":"` + name + `","os":"linux","group_id":"` + group + `","mode":"` + mode + `",
		"settings":[{"id":"set-1","name":"Firewall on","rules":["p:x"],"remediate_linux":"true"}]` + quarantine + `}`
}

func (f *enforceQuarantineFixture) policy(group, quarantine string) store.EnforcePolicy {
	f.t.Helper()
	w := f.route(f.author, "POST /api/enforce/policies", "", enforceBody(idgen.New("enfq-"), group, "enforce", quarantine))
	var out saveEnforcePolicyResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		f.t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteEnforcePolicy(context.Background(), out.Policy.ID) })
	return *out.Policy
}

// pass runs the policy as stored and returns how many quarantines it sent.
func (f *enforceQuarantineFixture) pass(id string, change ...func(*store.EnforcePolicy)) int {
	f.t.Helper()
	p := f.stored(id)
	for _, c := range change {
		c(&p)
	}
	targets, err := f.s.enforceTargets(f.ctx, p)
	if err != nil {
		f.t.Fatal(err)
	}
	f.sent.take()
	if _, err := f.s.runEnforceOn(f.ctx, p, targets, "scheduler"); err != nil {
		f.t.Fatal(err)
	}
	f.sent.mu.Lock()
	defer f.sent.mu.Unlock()
	n := 0
	for _, c := range f.sent.sent {
		if c.Cmd == proto.CmdQuarantine {
			n++
		}
	}
	return n
}

func (f *enforceQuarantineFixture) stored(id string) store.EnforcePolicy {
	f.t.Helper()
	p, err := f.st.GetEnforcePolicy(f.ctx, id)
	if err != nil || p == nil {
		f.t.Fatalf("policy: %v", err)
	}
	return *p
}

func (f *enforceQuarantineFixture) audits(p store.EnforcePolicy, action string) string {
	f.t.Helper()
	rows, err := f.st.ListAuditEvents(f.ctx, action, "", "", 500)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		if r.Target == p.Name {
			out = append(out, r.Detail)
		}
	}
	return strings.Join(out, "\n")
}

// free puts an endpoint back to released, as a person would.
func (f *enforceQuarantineFixture) free(id string) {
	f.t.Helper()
	q, err := f.st.GetEndpointQuarantine(f.ctx, id)
	if err != nil || q == nil {
		f.t.Fatalf("quarantine state: %v %v", q, err)
	}
	if ok, err := f.st.FinishEndpointQuarantine(f.ctx, id, q.ActionID, store.QuarantineReleased, "", "", nil); err != nil || !ok {
		f.t.Fatalf("release: %v %v", ok, err)
	}
}

func TestEnforceQuarantineAfterConsecutiveFailures(t *testing.T) {
	f := newEnforceQuarantineFixture(t)
	group := f.staticGroup(f.agent)

	off := f.policy(group, "")
	if off.Quarantine.Enabled || off.Quarantine.AfterFailures != 3 || off.Quarantine.MaxPerHour != 5 {
		t.Fatalf("a policy saved without saying so: %+v", off.Quarantine)
	}
	for range 5 {
		if f.pass(off.ID) != 0 {
			t.Fatal("quarantined with the setting off")
		}
	}

	p := f.policy(group, `{"enabled":true,"after_failures":2}`)
	if p.Quarantine.SetBy != f.author.Username {
		t.Fatalf("acts as %q", p.Quarantine.SetBy)
	}
	// Neither an answer nobody has, nor drift nobody tried to fix, nor a
	// fix nobody could judge is a reason, however often it comes back.
	for _, r := range []proto.EnforceResult{{State: "unknown"}, {State: "drifted"}, {State: "failed", Unverified: true}} {
		r.SettingID = "set-1"
		f.result = r
		for range 2 {
			if f.pass(p.ID) != 0 {
				t.Fatalf("quarantined for %+v", r)
			}
		}
	}
	if err := f.st.ClearEnforceResultsForPolicy(f.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	f.result = proto.EnforceResult{SettingID: "set-1", State: "failed"}
	if f.pass(p.ID) != 0 {
		t.Fatal("quarantined after one failure of two")
	}
	for _, mode := range []string{"report", dryRunMode} {
		if f.pass(p.ID, func(p *store.EnforcePolicy) { p.Mode = mode }) != 0 {
			t.Fatalf("quarantined in %s mode", mode)
		}
	}
	if err := f.st.ClearEnforceResultsForPolicy(f.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	f.pass(p.ID)
	if n := f.pass(p.ID); n != 1 {
		t.Fatalf("%d quarantines after the second failure", n)
	}
	q, err := f.st.GetEndpointQuarantine(f.ctx, f.agent)
	if err != nil || q == nil || q.State != store.QuarantineQuarantining || q.RequestedBy != f.author.Username || !strings.Contains(q.Reason, p.Name) {
		t.Fatalf("state %+v %v", q, err)
	}
	if f.pass(p.ID) != 0 {
		t.Fatal("quarantined an isolated endpoint again")
	}
	// Released by a person, it stays released while the same failure lasts.
	f.free(f.agent)
	if f.pass(p.ID) != 0 {
		t.Fatal("isolated again after somebody released it")
	}
	// Once it has held, failing anew is news.
	f.result.State = "compliant"
	f.pass(p.ID)
	f.result.State = "failed"
	f.pass(p.ID)
	if f.pass(p.ID) != 1 {
		t.Error("a new run of failures did not quarantine")
	}
	f.free(f.agent)
}

func TestEnforceQuarantineStopsAtItsLimit(t *testing.T) {
	f := newEnforceQuarantineFixture(t)
	ids := []string{f.agent, f.current(f.online("b")), f.current(f.online("c")), f.current(f.online("d"))}
	p := f.policy(f.staticGroup(ids...), `{"enabled":true,"after_failures":1,"max_per_hour":2}`)
	if n := f.pass(p.ID); n != 2 {
		t.Fatalf("%d quarantined with a limit of 2", n)
	}
	got := f.stored(p.ID).Quarantine
	if got.Enabled || got.StoppedAt == nil || !strings.Contains(got.StoppedReason, "limit") {
		t.Fatalf("after the limit: %+v", got)
	}
	if n := strings.Count(f.audits(p, "enforce.quarantine_stopped"), "reason"); n != 1 {
		t.Errorf("the stop was audited %d times", n)
	}
	guided := func() bool {
		items, err := f.s.guideEnforce(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			if it.key == "quarantine:"+p.ID {
				return true
			}
		}
		return false
	}
	if !guided() {
		t.Error("the Guide does not say it stopped")
	}
	if f.pass(p.ID) != 0 {
		t.Error("quarantined after it stopped itself")
	}
	// An unrelated edit does not turn it back on; saving the setting does.
	if w := f.route(f.author, "PUT /api/enforce/policies/{id}", p.ID, enforceBody(p.Name, p.GroupID, "enforce", "")); w.Code != 200 || !guided() {
		t.Fatalf("an edit without the setting: %d, guided %v", w.Code, guided())
	}
	if w := f.route(f.author, "PUT /api/enforce/policies/{id}", p.ID, enforceBody(p.Name, p.GroupID, "enforce", `{"enabled":true,"after_failures":1,"max_per_hour":9}`)); w.Code != 200 || guided() {
		t.Fatalf("turned on again: %d, guided %v", w.Code, guided())
	}
	if n := f.pass(p.ID); n != 2 {
		t.Errorf("%d quarantined after turning it on again, want the two left", n)
	}
}

func TestEnforceQuarantineAuthority(t *testing.T) {
	f := newEnforceQuarantineFixture(t)
	group := f.staticGroup(f.agent)
	deployer := f.user(auth.PermFleetRead, auth.PermDeployManage)
	const post, put = "POST /api/enforce/policies", "PUT /api/enforce/policies/{id}"
	on := `{"enabled":true,"after_failures":1}`
	for _, c := range []struct {
		who     *store.User
		mode, q string
		code    int
	}{
		{deployer, "enforce", on, http.StatusForbidden},
		{f.author, "report", on, http.StatusBadRequest},
		{f.author, "enforce", `{"enabled":true,"after_failures":4}`, http.StatusBadRequest},
		{f.author, "enforce", `{"enabled":true,"max_per_hour":101}`, http.StatusBadRequest},
		{f.author, "enforce", `{"enabled":true,"max_per_hour":-1}`, http.StatusBadRequest},
	} {
		if w := f.route(c.who, post, "", enforceBody("refused", group, c.mode, c.q)); w.Code != c.code {
			t.Errorf("%s %s: %d %s", c.mode, c.q, w.Code, w.Body)
		}
	}
	p := f.policy(group, on)
	// What the policy checks decides who is isolated, so editing it takes
	// the permission too; turning it off does not.
	if w := f.route(deployer, put, p.ID, enforceBody(p.Name, group, "enforce", "")); w.Code != http.StatusForbidden {
		t.Errorf("edited by somebody who may not quarantine: %d", w.Code)
	}
	if w := f.route(deployer, put, p.ID, enforceBody(p.Name, group, "enforce", `{"enabled":false}`)); w.Code != http.StatusOK {
		t.Errorf("turned off by somebody who may not quarantine: %d %s", w.Code, w.Body)
	}
	if w := f.route(f.author, put, p.ID, enforceBody(p.Name, group, "enforce", on)); w.Code != http.StatusOK {
		t.Fatalf("turned on again: %d", w.Code)
	}
	if w := f.route(f.author, put, p.ID, enforceBody(p.Name, group, "report", "")); w.Code != http.StatusOK || f.stored(p.ID).Quarantine.Enabled {
		t.Errorf("still on after going back to report mode: %d", w.Code)
	}

	// The person it acts as is checked again each time.
	p = f.policy(group, on)
	if _, err := f.st.SetUserActive(f.ctx, f.author.ID, false); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateAccess()
	if f.pass(p.ID) != 0 || f.stored(p.ID).Quarantine.StoppedAt == nil {
		t.Error("acted as an inactive account, or did not say that it stopped")
	}
	if _, err := f.st.SetUserActive(f.ctx, f.author.ID, true); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateAccess()

	// Rights over another endpoint only: refused once, not every pass.
	scoped := f.scopedUser(f.staticGroup(f.online("elsewhere")), auth.PermFleetRead, auth.PermDeployManage, auth.PermThreatsQuarantine)
	p = f.policy(group, on)
	stored := f.stored(p.ID)
	stored.Quarantine.SetBy = scoped.Username
	if err := f.st.UpsertEnforcePolicy(f.ctx, stored); err != nil {
		t.Fatal(err)
	}
	if f.pass(p.ID)+f.pass(p.ID) != 0 {
		t.Error("quarantined outside the author's management rights")
	}
	if a := f.audits(p, "enforce.quarantine_refused"); strings.Count(a, "management rights") != 1 {
		t.Errorf("refusals: %s", a)
	}

	// An agent that does not say it checks for the broker.
	old := f.online("old")
	p = f.policy(f.staticGroup(old), on)
	if f.pass(p.ID) != 0 || !strings.Contains(f.audits(p, "enforce.quarantine_refused"), "broker") {
		t.Errorf("an older agent: %s", f.audits(p, "enforce.quarantine_refused"))
	}

	// A deleted group targets nobody.
	p = f.policy(f.staticGroup(f.agent), on)
	if _, _, err := f.st.DeleteComputerGroupAndOrphans(f.ctx, p.GroupID); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateAccess()
	if f.pass(p.ID) != 0 {
		t.Error("a deleted group quarantined")
	}
}

func TestEnforceQuarantineWaitsForApproval(t *testing.T) {
	f := newEnforceQuarantineFixture(t)
	group := f.staticGroup(f.agent)
	policy := store.ApprovalPolicy{ID: idgen.New("apol-"), Name: idgen.New("enfq-policy-"), Module: "shell", GroupIDs: []string{group}, Enabled: true}
	if err := f.st.UpsertApprovalPolicy(f.ctx, policy); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteApprovalPolicy(context.Background(), policy.ID) })
	p := f.policy(group, `{"enabled":true,"after_failures":1}`)
	if f.pass(p.ID)+f.pass(p.ID) != 0 {
		t.Fatal("it ran past the approval policy")
	}
	pending, err := f.st.ListApprovalRequests(f.ctx, "pending", 200)
	if err != nil {
		t.Fatal(err)
	}
	var mine []store.ApprovalRequest
	for _, r := range pending {
		if strings.Contains(r.Summary, p.Name) {
			mine = append(mine, r)
		}
	}
	if len(mine) != 1 || mine[0].RequestedBy != f.author.Username || len(mine[0].AgentIDs) != 1 || mine[0].AgentIDs[0] != f.agent {
		t.Fatalf("parked %+v", mine)
	}
	if _, ok := f.s.replayable()["POST /api/agents/{id}/quarantine"]; !ok {
		t.Error("the parked request cannot be replayed")
	}
	f.sent.take()
	if w := f.route(f.approver, "POST /api/approvals/{id}/decide", mine[0].ID, `{"decision":"approve"}`); w.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", w.Code, w.Body)
	}
	eventually(t, "the approved quarantine", func() bool { return reached(f.sent.take(), f.agent) })
}
