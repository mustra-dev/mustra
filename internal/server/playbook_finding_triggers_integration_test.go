package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

const waitStep = `[{"id":"pbs-1","kind":"wait","seconds":1}]`

type findingFixture struct {
	*mcpFixture
	author *store.User // saved the trigger
	owner  *store.User // saved the playbook
	agents *yaraAgents
}

func newFindingFixture(t *testing.T) *findingFixture {
	f := &findingFixture{mcpFixture: newMCPFixture(t)}
	f.s.runs = newInflight()
	f.author = f.user(auth.PermFleetRead, auth.PermDeployManage, auth.PermThreatsQuarantine)
	f.owner = f.user(auth.PermFleetRead, auth.PermDeployManage, auth.PermThreatsQuarantine)
	f.agents = &yaraAgents{quarantineAgent: quarantineAgent{reply: func(proto.AgentCommand) (proto.AgentCommandResult, error) {
		return proto.AgentCommandResult{OK: false, Output: "refused by the test"}, nil
	}}}
	f.s.agentRequest = f.agents.request
	return f
}

func (f *findingFixture) playbook(group, steps string) store.Playbook {
	f.t.Helper()
	pb := store.Playbook{ID: idgen.New("pb-"), Name: idgen.New("finding-pb-"), OS: "linux", GroupID: group, Enabled: true,
		Steps: []byte(steps), UpdatedBy: f.owner.Username}
	if err := f.st.UpsertPlaybook(f.ctx, pb, nil); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeletePlaybook(context.Background(), pb.ID) })
	return pb
}

func (f *findingFixture) trigger(pb store.Playbook, extra string) store.PlaybookTrigger {
	f.t.Helper()
	w := f.route(f.author, "POST /api/playbook-triggers", "", `{"playbook_id":"`+pb.ID+`","kind":"finding","finding_kinds":["yara"]`+extra+`}`)
	var tr store.PlaybookTrigger
	if w.Code >= 300 || json.Unmarshal(w.Body.Bytes(), &tr) != nil {
		f.t.Fatalf("save trigger: %d %s", w.Code, w.Body)
	}
	return tr
}

func (f *findingFixture) find(agentID, value string) detectionFinding {
	return detectionFinding{Kind: "yara", RuleID: "drule-t", Name: "Evil Loader", Severity: "critical", AgentID: agentID, Value: value, At: time.Now()}
}

func (f *findingFixture) runsOf(pb store.Playbook) []store.PlaybookRun {
	f.t.Helper()
	all, err := f.st.ListPlaybookRuns(f.ctx, 200)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []store.PlaybookRun
	for _, r := range all {
		if r.PlaybookID == pb.ID {
			out = append(out, r)
		}
	}
	return out
}

// started waits for a playbook's first run, when something else starts it.
func (f *findingFixture) started(pb store.Playbook) {
	f.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); len(f.runsOf(pb)) == 0; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(deadline) {
			f.t.Fatal("nothing started the playbook")
		}
	}
}

// settle waits for a playbook's runs to end or pause.
func (f *findingFixture) settle(pb store.Playbook) []store.PlaybookRun {
	f.t.Helper()
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		runs, busy := f.runsOf(pb), false
		for _, r := range runs {
			busy = busy || r.Status == "running"
		}
		if !busy {
			return runs
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("still running: %+v", runs)
		}
	}
}

// audited returns the details of a playbook's audit rows for an action.
func (f *findingFixture) audited(pb store.Playbook, action string) []string {
	f.t.Helper()
	rows, err := f.st.ListAuditEvents(f.ctx, action, "", "", 500)
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for _, r := range rows {
		if r.Target == pb.Name {
			out = append(out, r.Detail)
		}
	}
	return out
}

func (f *findingFixture) stored(id string) store.PlaybookTrigger {
	f.t.Helper()
	tr, err := f.st.GetPlaybookTrigger(f.ctx, id)
	if err != nil || tr == nil {
		f.t.Fatalf("trigger: %v", err)
	}
	return *tr
}

// One finding runs the playbook on that endpoint and no other; everything
// that is not a new, matching finding on a targeted endpoint runs nothing.
func TestFindingTriggerRunsOnItsEndpointOnly(t *testing.T) {
	f := newFindingFixture(t)
	second, outside := f.online("second"), f.online("outside")
	pb := f.playbook(f.staticGroup(f.agent, second), waitStep)

	// Off unless chosen.
	off := f.trigger(pb, "")
	if off.Enabled || off.MaxEndpointsPerHour != findingDefaultHourly || off.MinIntervalSeconds != findingDefaultCooldown {
		t.Fatalf("a trigger saved without saying so: %+v", off)
	}
	f.s.fireFindingTriggers(f.ctx, f.find(f.agent, "/a"))
	if runs := f.runsOf(pb); len(runs) != 0 {
		t.Fatalf("a trigger that is off ran: %+v", runs)
	}
	if err := f.st.DeletePlaybookTrigger(f.ctx, off.ID); err != nil {
		t.Fatal(err)
	}

	before := time.Now()
	tr := f.trigger(pb, `,"enabled":true,"severity":"critical","title_match":"loader"`)
	for what, change := range map[string]func(*detectionFinding){
		"no endpoint":    func(d *detectionFinding) { d.AgentID = "" },
		"wrong kind":     func(d *detectionFinding) { d.Kind = "signal" },
		"wrong severity": func(d *detectionFinding) { d.Severity = "" },
		"wrong name":     func(d *detectionFinding) { d.Name = "Other" },
		"before trigger": func(d *detectionFinding) { d.At = before.Add(-time.Second) },
		"not a target":   func(d *detectionFinding) { d.AgentID = outside },
		"gone endpoint":  func(d *detectionFinding) { d.AgentID = "agt-gone" },
	} {
		d := f.find(f.agent, "/"+what)
		change(&d)
		f.s.fireFindingTriggers(f.ctx, d)
		if runs := f.runsOf(pb); len(runs) != 0 {
			t.Fatalf("%s: ran %+v", what, runs)
		}
	}
	if len(f.audited(pb, "playbook.trigger_refused")) != 2 {
		t.Errorf("refusals audited: %v", f.audited(pb, "playbook.trigger_refused"))
	}

	f.s.fireFindingTriggers(f.ctx, f.find(f.agent, "/a"))
	runs := f.settle(pb)
	if len(runs) != 1 || runs[0].AgentCount != 1 || runs[0].TriggeredBy != findingTriggerActor {
		t.Fatalf("runs %+v", runs)
	}
	dep, err := f.st.GetPlaybookRun(f.ctx, runs[0].ID)
	if err != nil || dep == nil || dep.Status != "succeeded" {
		t.Fatalf("run %+v %v", dep, err)
	}
	if a := f.audited(pb, "playbook.triggered"); len(a) != 1 || !strings.Contains(a[0], runs[0].ID) || !strings.Contains(a[0], f.author.Username) {
		t.Errorf("audit %v", a)
	}
	// The same finding again, and another one within the cooldown.
	for _, v := range []string{"/a", "/b", "/c"} {
		f.s.fireFindingTriggers(f.ctx, f.find(f.agent, v))
	}
	if runs := f.settle(pb); len(runs) != 1 {
		t.Fatalf("a repeated finding ran again: %+v", runs)
	}
	if held := f.audited(pb, "playbook.trigger_held"); len(held) != 1 {
		t.Errorf("held findings audited %d times, want once per cooldown", len(held))
	}
	// The cooldown is per endpoint.
	f.s.fireFindingTriggers(f.ctx, f.find(second, "/a"))
	if runs := f.settle(pb); len(runs) != 2 {
		t.Fatalf("the second endpoint did not run: %+v", runs)
	}
	if got := f.stored(tr.ID); got.FireCount != 2 || !got.Enabled {
		t.Errorf("trigger after two starts: %+v", got)
	}

	// A playbook whose group is deleted targets nobody.
	if _, _, err := f.st.DeleteComputerGroupAndOrphans(f.ctx, pb.GroupID); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateAccess()
	third := f.online("third")
	f.s.fireFindingTriggers(f.ctx, f.find(third, "/a"))
	if runs := f.settle(pb); len(runs) != 2 {
		t.Fatalf("a deleted group widened the trigger: %+v", runs)
	}
}

// At its hourly number of endpoints the trigger turns itself off and the
// Guide says so until somebody saves it enabled again.
func TestFindingTriggerStopsAtItsLimit(t *testing.T) {
	f := newFindingFixture(t)
	ids := []string{f.agent, f.online("two"), f.online("three"), f.online("four")}
	pb := f.playbook(f.staticGroup(ids...), waitStep)
	tr := f.trigger(pb, `,"enabled":true,"max_endpoints_per_hour":2`)
	for _, id := range ids {
		f.s.fireFindingTriggers(f.ctx, f.find(id, "/a"))
	}
	if runs := f.settle(pb); len(runs) != 2 {
		t.Fatalf("%d runs with a limit of 2", len(runs))
	}
	got := f.stored(tr.ID)
	if got.Enabled || got.StoppedAt == nil || !strings.Contains(got.StoppedReason, "2 endpoints") {
		t.Fatalf("after the limit: %+v", got)
	}
	if n := len(f.audited(pb, "playbook.trigger_stopped")); n != 1 {
		t.Errorf("the stop was audited %d times", n)
	}
	guided := func() bool {
		items, err := f.s.guidePlaybookTriggers(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			if it.key == "trigger:"+tr.ID && strings.Contains(it.title, pb.Name) {
				return true
			}
		}
		return false
	}
	if !guided() {
		t.Error("the Guide does not say that the trigger stopped")
	}
	body := `{"playbook_id":"` + pb.ID + `","kind":"finding","finding_kinds":["yara"],"max_endpoints_per_hour":10,"enabled":true}`
	if w := f.route(f.author, "PUT /api/playbook-triggers/{id}", tr.ID, body); w.Code >= 300 {
		t.Fatalf("turn on again: %d %s", w.Code, w.Body)
	}
	if got = f.stored(tr.ID); !got.Enabled || got.StoppedAt != nil || got.StoppedReason != "" || guided() {
		t.Errorf("turned on again: %+v", got)
	}
	// What was found while it was off stays undone.
	old := f.find(ids[3], "/old")
	old.At = time.Now().Add(-time.Minute)
	f.s.fireFindingTriggers(f.ctx, old)
	if runs := f.settle(pb); len(runs) != 2 {
		t.Errorf("a finding from before the trigger was turned on ran")
	}
}

// Whoever saved the trigger, and whoever saved the playbook, must still be
// allowed to do this by hand when the finding arrives.
func TestFindingTriggerAuthority(t *testing.T) {
	f := newFindingFixture(t)
	group := f.staticGroup(f.agent)
	quarantine := `[{"id":"pbs-1","kind":"quarantine","operation":"quarantine","quarantine_reason":"malware"}]`
	pb := f.playbook(group, quarantine)
	f.trigger(pb, `,"enabled":true`)

	refused := func(what, want string) {
		t.Helper()
		n := len(f.audited(pb, "playbook.trigger_refused"))
		f.s.fireFindingTriggers(f.ctx, f.find(f.agent, "/"+what))
		if runs := f.settle(pb); len(runs) != 0 || len(f.agents.take()) != 0 {
			t.Fatalf("%s: it ran", what)
		}
		a := f.audited(pb, "playbook.trigger_refused")
		if len(a) != n+1 || !strings.Contains(strings.Join(a, "\n"), want) {
			t.Errorf("%s: audit %v, want one about %q", what, a, want)
		}
	}
	setPerms := func(u *store.User, perms ...string) {
		t.Helper()
		ids, err := f.st.ListUserRoleIDs(f.ctx, u.ID)
		if err != nil || len(ids) != 1 {
			t.Fatalf("roles %v %v", ids, err)
		}
		if _, err := f.st.UpdateRole(f.ctx, ids[0], ids[0], "", perms, nil); err != nil {
			t.Fatal(err)
		}
		f.s.invalidateAccess()
	}
	all := []string{auth.PermFleetRead, auth.PermDeployManage, auth.PermThreatsQuarantine}
	for name, u := range map[string]*store.User{"trigger author": f.author, "playbook author": f.owner} {
		setPerms(u, auth.PermFleetRead, auth.PermDeployManage)
		refused(name+" may not quarantine", auth.PermThreatsQuarantine)
		setPerms(u, auth.PermFleetRead, auth.PermThreatsQuarantine)
		refused(name+" may not deploy", auth.PermDeployManage)
		setPerms(u, all...)
		if _, err := f.st.SetUserActive(f.ctx, u.ID, false); err != nil {
			t.Fatal(err)
		}
		f.s.invalidateAccess()
		refused(name+" is inactive", "inactive")
		if _, err := f.st.SetUserActive(f.ctx, u.ID, true); err != nil {
			t.Fatal(err)
		}
		f.s.invalidateAccess()
	}

	// Allowed again: the quarantine command goes to that endpoint.
	f.s.fireFindingTriggers(f.ctx, f.find(f.agent, "/ok"))
	f.settle(pb)
	if sent := f.agents.take(); len(sent) != 1 || !reached(sent, f.agent) {
		t.Fatalf("quarantine sent to %v", sent)
	}

	// Management rights over another endpoint only.
	elsewhere := f.scopedUser(f.staticGroup(f.online("elsewhere")), all...)
	err := f.s.findingAuthority(f.ctx, []string{elsewhere.Username}, []playbookStep{{Kind: "wait"}}, f.agent)
	if err == nil || !strings.Contains(err.Error(), "management rights") {
		t.Errorf("an author without rights over the endpoint: %v", err)
	}
}

func TestFindingTriggerRefusedAtSave(t *testing.T) {
	f := newFindingFixture(t)
	group := f.staticGroup(f.agent)
	quarantine := f.playbook(group, `[{"id":"pbs-1","kind":"quarantine","operation":"quarantine"}]`)
	plain := f.playbook(group, waitStep)
	const post = "POST /api/playbook-triggers"
	for _, c := range []struct {
		pb   store.Playbook
		rest string
		want string
	}{
		{quarantine, `"kind":"event"`, "only a person or a finding trigger"},
		{quarantine, `"kind":"webhook"`, "only a person or a finding trigger"},
		{plain, `"kind":"finding"`, "choose which findings"},
		{plain, `"kind":"finding","finding_kinds":["guide"]`, "no kind of finding"},
		{plain, `"kind":"finding","finding_kinds":["yara"],"severity":"high"`, "severity"},
		{plain, `"kind":"finding","finding_kinds":["yara"],"max_endpoints_per_hour":101`, "1 to 100"},
		{plain, `"kind":"finding","finding_kinds":["yara"],"max_endpoints_per_hour":-1`, "1 to 100"},
	} {
		w := f.route(f.author, post, "", `{"playbook_id":"`+c.pb.ID+`",`+c.rest+`}`)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s", c.rest, w.Code, w.Body)
		}
	}
	deployer := f.user(auth.PermFleetRead, auth.PermDeployManage)
	finding := `{"playbook_id":"` + quarantine.ID + `","kind":"finding","finding_kinds":["yara"],"enabled":true}`
	if w := f.route(deployer, post, "", finding); w.Code != http.StatusForbidden {
		t.Errorf("quarantine trigger without threats.quarantine: %d %s", w.Code, w.Body)
	}
	// Its schedule is still refused when it would run.
	if err := unattendedPlaybookAllowed(quarantine); err == nil {
		t.Error("a quarantine playbook may run on a schedule")
	}
}

// An approval policy parks the run under the trigger's author, who then may
// not approve it; an approval step inside the playbook may not be decided
// by either author.
func TestFindingTriggerApprovals(t *testing.T) {
	f := newFindingFixture(t)
	group := f.staticGroup(f.agent)
	pb := f.playbook(group, `[{"id":"pbs-1","kind":"quarantine","operation":"quarantine"}]`)
	f.trigger(pb, `,"enabled":true`)
	// The policy for isolating by hand, not one for playbooks.
	policy := store.ApprovalPolicy{ID: idgen.New("apol-"), Name: idgen.New("finding-policy-"), Module: "shell", GroupIDs: []string{group}, Enabled: true}
	if err := f.st.UpsertApprovalPolicy(f.ctx, policy); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteApprovalPolicy(context.Background(), policy.ID) })
	f.s.fireFindingTriggers(f.ctx, f.find(f.agent, "/a"))
	if runs := f.runsOf(pb); len(runs) != 0 || len(f.agents.take()) != 0 {
		t.Fatalf("it ran past the approval policy: %+v", runs)
	}
	pending, err := f.st.ListApprovalRequests(f.ctx, "pending", 200)
	if err != nil {
		t.Fatal(err)
	}
	var req store.ApprovalRequest
	for _, p := range pending {
		if strings.Contains(p.Summary, pb.Name) {
			req = p
		}
	}
	if req.ID == "" || req.RequestedBy != f.author.Username || len(req.AgentIDs) != 1 || req.AgentIDs[0] != f.agent {
		t.Fatalf("parked request %+v", req)
	}
	grant := func(u *store.User) {
		t.Helper()
		role, err := f.st.CreateRole(f.ctx, idgen.New("role-"), idgen.New("decide-"), "", []string{auth.PermApprovalsDecide}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteRole(context.Background(), role.ID) })
		if err := f.st.AssignUserRole(f.ctx, u.ID, role.ID); err != nil {
			t.Fatal(err)
		}
		f.s.invalidateAccess()
	}
	grant(f.author)
	grant(f.owner)
	const decide = "POST /api/approvals/{id}/decide"
	if w := f.route(f.author, decide, req.ID, `{"decision":"approve"}`); w.Code != http.StatusForbidden {
		t.Errorf("the trigger's author approved their own run: %d %s", w.Code, w.Body)
	}
	if w := f.route(f.approver, decide, req.ID, `{"decision":"approve"}`); w.Code != http.StatusOK {
		t.Fatalf("somebody else could not approve: %d %s", w.Code, w.Body)
	}
	f.started(pb) // an approved request is replayed in the background
	if runs := f.settle(pb); len(runs) != 1 || runs[0].AgentCount != 1 {
		t.Fatalf("approved run: %+v", runs)
	}
	if err := f.st.DeleteApprovalPolicy(f.ctx, policy.ID); err != nil {
		t.Fatal(err)
	}

	// An approval step in the playbook.
	gated := f.playbook(group, `[{"id":"pbs-1","kind":"approval"},{"id":"pbs-2","kind":"wait","seconds":1}]`)
	f.trigger(gated, `,"enabled":true`)
	f.s.fireFindingTriggers(f.ctx, f.find(f.agent, "/a"))
	runs := f.settle(gated)
	if len(runs) != 1 {
		t.Fatalf("gated runs %+v", runs)
	}
	const gate = "POST /api/playbook-approvals/{id}"
	for _, u := range []*store.User{f.author, f.owner} {
		if w := f.route(u, gate, runs[0].ID, `{"approve":true}`); w.Code != http.StatusForbidden {
			t.Errorf("an author decided the run's own approval: %d %s", w.Code, w.Body)
		}
	}
	// An author who lost their rights since: the rest of the run is off.
	if _, err := f.st.SetUserActive(f.ctx, f.author.ID, false); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateAccess()
	pause, err := f.st.GetPlaybookPause(f.ctx, runs[0].ID)
	if err != nil || pause == nil {
		t.Fatalf("pause: %v", err)
	}
	var he httpError
	if err := f.s.checkFindingPause(f.ctx, *pause, f.approver.Username, true); !errors.As(err, &he) || he.code != http.StatusConflict {
		t.Errorf("approved for an inactive author: %v", err)
	}
	// Nor by an author through an API token, whose name is not theirs.
	viaToken := auth.WithToken(auth.WithUser(f.ctx, &store.User{ID: auth.APITokenUserID, Username: "token:ci", Active: true}),
		[]string{auth.PermApprovalsDecide}, &auth.TokenInfo{ID: "tok-1", Name: "ci", CreatorID: f.author.ID})
	if err := f.s.checkFindingPause(viaToken, *pause, "token:ci", false); !errors.As(err, &he) || he.code != http.StatusForbidden {
		t.Errorf("an author decided it with a token: %v", err)
	}
	if err := f.s.checkFindingPause(f.ctx, *pause, f.approver.Username, false); err != nil {
		t.Errorf("a rejection was refused: %v", err)
	}
	if _, err := f.st.SetUserActive(f.ctx, f.author.ID, true); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateAccess()
	if w := f.route(f.approver, gate, runs[0].ID, `{"approve":true}`); w.Code >= 300 {
		t.Errorf("somebody else could not decide it: %d %s", w.Code, w.Body)
	}
	f.settle(gated)
}

// The real path: a YARA report with a new match starts the playbook, and
// the same match in a later scan does not.
func TestYaraMatchStartsPlaybook(t *testing.T) {
	f := newFindingFixture(t)
	pb := f.playbook(f.staticGroup(f.agent), waitStep)
	f.trigger(pb, `,"enabled":true`)
	rule := f.yaraRule()
	report := func() {
		t.Helper()
		sc := store.YaraScan{ID: idgen.New("yscan-"), AgentID: f.agent, Paths: []string{"/tmp"}, RuleIDs: []string{rule.ID},
			Origin: "manual", Status: "dispatched", RequestedAt: time.Now()}
		if err := f.st.CreateYaraScan(f.ctx, sc); err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(proto.YaraScanReport{AgentID: f.agent, ScanID: sc.ID,
			Matches: []proto.YaraFileMatch{{RuleID: rule.ID, Path: "/tmp/x", SHA256: strings.Repeat("a", 64)}}})
		if err := f.s.recordYaraReport(f.ctx, proto.SensorSnapshot{AgentID: f.agent, Data: data}); err != nil {
			t.Fatal(err)
		}
	}
	report()
	f.started(pb)
	report()
	time.Sleep(300 * time.Millisecond)
	if runs := f.settle(pb); len(runs) != 1 {
		t.Fatalf("runs %+v", runs)
	}
}

// A finding that waits for a fleet-wide run of the playbook goes ahead once
// that ends, unless the trigger was turned off meanwhile.
func TestFindingTriggerTurnedOffWhileWaiting(t *testing.T) {
	f := newFindingFixture(t)
	for _, off := range []bool{false, true} {
		pb := f.playbook("", waitStep)
		tr := f.trigger(pb, `,"enabled":true`)
		if !f.s.runs.claim("playbook:" + pb.ID) {
			t.Fatal("claim")
		}
		done := make(chan struct{})
		go func() { defer close(done); f.s.fireFindingTriggers(f.ctx, f.find(f.agent, "/wait")) }()
		for deadline := time.Now().Add(10 * time.Second); f.stored(tr.ID).FireCount == 0; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the finding was never claimed")
			}
		}
		time.Sleep(100 * time.Millisecond) // into the wait
		if off {
			body := `{"playbook_id":"` + pb.ID + `","kind":"finding","finding_kinds":["yara"],"enabled":false}`
			if w := f.route(f.author, "PUT /api/playbook-triggers/{id}", tr.ID, body); w.Code >= 300 {
				t.Fatalf("turn off: %d %s", w.Code, w.Body)
			}
		}
		f.s.runs.release("playbook:" + pb.ID)
		<-done
		if runs := f.settle(pb); (len(runs) == 0) != off {
			t.Errorf("turned off %v: %d runs", off, len(runs))
		}
	}
}

// Whoever saves a trigger last is who it acts as, whatever its kind.
func TestTriggerActsAsItsLastEditor(t *testing.T) {
	f := newFindingFixture(t)
	pb := f.playbook("", waitStep)
	for _, kind := range []string{store.TriggerEvent, store.TriggerWebhook, store.TriggerFinding} {
		body := `{"playbook_id":"` + pb.ID + `","kind":"` + kind + `","finding_kinds":["yara"],"enabled":false}`
		w := f.route(f.author, "POST /api/playbook-triggers", "", body)
		var tr store.PlaybookTrigger
		if w.Code >= 300 || json.Unmarshal(w.Body.Bytes(), &tr) != nil {
			t.Fatalf("%s: save: %d %s", kind, w.Code, w.Body)
		}
		if w := f.route(f.owner, "PUT /api/playbook-triggers/{id}", tr.ID, body); w.Code >= 300 {
			t.Fatalf("%s: edit: %d %s", kind, w.Code, w.Body)
		}
		if got := f.stored(tr.ID).CreatedBy; got != f.owner.Username {
			t.Errorf("%s: acts as %q after %q edited it", kind, got, f.owner.Username)
		}
	}
}
