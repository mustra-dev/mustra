package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// route calls a registered route as a user, through its permission wrapper
// and the shared endpoint-action gate.
func (f *mcpFixture) route(u *store.User, pattern, id, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	i := slices.IndexFunc(f.s.routeLog.entries, func(e routeEntry) bool { return e.Pattern == pattern })
	if i < 0 {
		f.t.Fatalf("%s is not registered", pattern)
	}
	method, path, _ := strings.Cut(pattern, " ")
	r := httptest.NewRequest(method, strings.ReplaceAll(path, "{id}", id), strings.NewReader(body))
	r.SetPathValue("id", id)
	w := httptest.NewRecorder()
	f.s.routeLog.entries[i].Handler.ServeHTTP(w, r.WithContext(auth.WithUser(f.ctx, u)))
	return w
}

// online registers another endpoint that has just reported.
func (f *mcpFixture) online(name string) string {
	f.t.Helper()
	id := idgen.New("agt-")
	if err := f.st.UpsertOnRegister(f.ctx, id, proto.AgentInfo{Hostname: idgen.New(name + "-"), OS: "linux"}); err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.RecordHeartbeat(f.ctx, id, time.Now()); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteAgent(context.Background(), id) })
	return id
}

// scopedUser holds perms over one computer group only.
func (f *mcpFixture) scopedUser(group string, perms ...string) *store.User {
	f.t.Helper()
	u, err := f.st.CreateLocalUser(f.ctx, idgen.New("usr-"), idgen.New("scoped-"), "", "scoped test")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteUser(context.Background(), u.ID) })
	role, err := f.st.CreateRole(f.ctx, idgen.New("role-"), idgen.New("scoped-role-"), "", perms, []string{group})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteRole(context.Background(), role.ID) })
	if err := f.st.AssignUserRole(f.ctx, u.ID, role.ID); err != nil {
		f.t.Fatal(err)
	}
	f.s.invalidateAccess()
	return u
}

func (f *mcpFixture) staticGroup(members ...string) string {
	f.t.Helper()
	g, err := f.st.UpsertComputerGroup(f.ctx, store.ComputerGroup{ID: idgen.New("cgrp-"), Name: idgen.New("grp-"),
		Kind: "static", MatchMode: "all", MemberIDs: members})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _, _, _ = f.st.DeleteComputerGroupAndOrphans(context.Background(), g.ID) })
	return g.ID
}

func (f *mcpFixture) yaraRule() store.DetectionRule {
	f.t.Helper()
	name := "r" + strings.ReplaceAll(idgen.New(""), "-", "")[:12]
	r, _, err := f.st.SaveDetectionRule(f.ctx, store.DetectionRule{ID: idgen.New("drule-"), Kind: "yara", Name: name,
		Source: "rule " + name + ` { strings: $a = "x" condition: $a }`, Severity: "critical", Tags: []string{}, Enabled: true})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteDetectionRule(context.Background(), r.ID) })
	return *r
}

// yaraAgents records which endpoints were sent a scan.
type yaraAgents struct {
	quarantineAgent
	to []string
}

func (y *yaraAgents) request(ctx context.Context, subject string, payload []byte) ([]byte, error) {
	y.mu.Lock()
	y.to = append(y.to, subject)
	y.mu.Unlock()
	return y.quarantineAgent.request(ctx, subject, payload)
}

func (y *yaraAgents) take() []string {
	y.mu.Lock()
	defer y.mu.Unlock()
	out := y.to
	y.to, y.sent = nil, nil
	return out
}

func reached(subjects []string, agentID string) bool {
	return slices.ContainsFunc(subjects, func(s string) bool { return strings.Contains(s, agentID) })
}

// A scheduled scan runs as its author, on exactly what it names, never
// twice at once on an endpoint, and never on the fleet because a group went.
func TestYaraScheduleRuns(t *testing.T) {
	f := newMCPFixture(t)
	agents := &yaraAgents{quarantineAgent: quarantineAgent{reply: func(proto.AgentCommand) (proto.AgentCommandResult, error) {
		return proto.AgentCommandResult{OK: true, Output: "started"}, nil
	}}}
	f.s.agentRequest = agents.request
	author := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	other := f.online("bystander")
	rule := f.yaraRule()
	group := f.staticGroup(f.agent)

	save := func(body string) store.YaraSchedule {
		t.Helper()
		w := f.route(author, "POST /api/hunt/rule-schedules", "", body)
		var y store.YaraSchedule
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &y) != nil {
			t.Fatalf("save: %d %s", w.Code, w.Body)
		}
		t.Cleanup(func() { _, _ = f.st.DeleteYaraSchedule(context.Background(), y.ID) })
		return y
	}
	// fire runs the schedule at its next occurrence and returns it after.
	fire := func(id string) store.YaraSchedule {
		t.Helper()
		y, err := f.st.GetYaraSchedule(f.ctx, id)
		if err != nil || y == nil || y.NextRunAt == nil {
			t.Fatalf("schedule %+v %v", y, err)
		}
		f.s.runDueYaraSchedules(f.ctx, *y.NextRunAt)
		if y, err = f.st.GetYaraSchedule(f.ctx, id); err != nil || y == nil {
			t.Fatal(err)
		}
		return *y
	}

	y := save(`{"name":"tmp ` + group + `","paths":["/tmp"],"rule_ids":["` + rule.ID + `"],"group_ids":["` + group + `"],"kind":"daily","time_of_day":"03:00","enabled":true}`)
	if y.CreatedBy != author.Username || y.NextRunAt == nil {
		t.Fatalf("saved %+v", y)
	}
	ran := fire(y.ID)
	sent := agents.take()
	if len(sent) != 1 || !reached(sent, f.agent) || !strings.HasPrefix(ran.LastResult, "1 scan(s) started") {
		t.Fatalf("sent to %v, result %q", sent, ran.LastResult)
	}
	if ran.NextRunAt == nil || !ran.NextRunAt.After(*y.NextRunAt) {
		t.Fatalf("next run %v after %v", ran.NextRunAt, y.NextRunAt)
	}
	// The same occurrence is not fired again.
	f.s.runDueYaraSchedules(f.ctx, *y.NextRunAt)
	if again := agents.take(); len(again) != 0 {
		t.Fatalf("one occurrence fired twice: %v", again)
	}

	scans, err := f.st.ListYaraScans(f.ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	var scan store.YaraScan
	for _, sc := range scans {
		if sc.ScheduleID == y.ID {
			scan = sc
		}
	}
	if scan.AgentID != f.agent || scan.Origin != "schedule" {
		t.Fatalf("recorded scan %+v", scan)
	}

	// Still running from the last occurrence: not started again. Running
	// so long that it was lost: started.
	now := time.Now().UTC()
	cur, _ := f.st.GetYaraSchedule(f.ctx, y.ID)
	res, err := f.s.fireYaraSchedule(f.ctx, *cur, now.Add(time.Hour))
	if err != nil || len(agents.take()) != 0 || !strings.Contains(res, "1 still running the last scan") {
		t.Fatalf("overlapping scan: %q %v", res, err)
	}
	if res, err = f.s.fireYaraSchedule(f.ctx, *cur, now.Add(yaraScanLost+time.Hour)); err != nil || len(agents.take()) != 1 {
		t.Fatalf("after a lost scan: %q %v", res, err)
	}
	finish := func() {
		t.Helper()
		scans, _ := f.st.ListYaraScans(f.ctx, 50)
		for _, sc := range scans {
			if sc.ScheduleID == y.ID {
				if _, err := f.st.FinishYaraScan(f.ctx, sc.AgentID, store.YaraScan{ID: sc.ID, Status: "finished"}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	finish()

	// A window that is closed at the time holds it back.
	at := now.Add(12 * time.Hour)
	win := store.MaintenanceWindow{ID: idgen.New("mw-"), Name: idgen.New("yara-win-"), Enabled: true, GroupIDs: []string{group},
		Weekdays: []int{0, 1, 2, 3, 4, 5, 6}, StartTime: now.Format("15:04"), DurationMinutes: 60, Timezone: "UTC", AppliesTo: []string{"deploy"}}
	if err := f.st.UpsertMaintenanceWindow(f.ctx, win); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateWindowGate()
	if res, err = f.s.fireYaraSchedule(f.ctx, *cur, at); err != nil || len(agents.take()) != 0 || !strings.Contains(res, "1 outside a maintenance window") {
		t.Fatalf("closed window: %q %v", res, err)
	}
	if err := f.st.DeleteMaintenanceWindow(f.ctx, win.ID); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateWindowGate()

	refused := func(what, want string) {
		t.Helper()
		if res, err := f.s.fireYaraSchedule(f.ctx, *cur, now); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: result %q, error %v; want one about %q", what, res, err, want)
		}
		if sent := agents.take(); len(sent) != 0 {
			t.Errorf("%s: still sent to %v", what, sent)
		}
	}
	rule.Enabled = false
	if _, err := f.st.UpdateDetectionRule(f.ctx, rule); err != nil {
		t.Fatal(err)
	}
	refused("disabled rule", "none of its YARA rules")
	rule.Enabled = true
	if _, err := f.st.UpdateDetectionRule(f.ctx, rule); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.SetUserActive(f.ctx, author.ID, false); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateAccess()
	refused("inactive author", "inactive")
	if _, err := f.st.SetUserActive(f.ctx, author.ID, true); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateAccess()
	reader := f.user(auth.PermFleetRead)
	cur.CreatedBy = reader.Username
	refused("author without the permission", auth.PermSettingsManage)
	cur.CreatedBy = author.Username

	// The group is deleted: nobody is scanned, least of all everybody.
	if _, _, err := f.st.DeleteComputerGroupAndOrphans(f.ctx, group); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateAccess()
	ran = fire(y.ID)
	if sent := agents.take(); len(sent) != 0 || !strings.HasPrefix(ran.LastResult, "No endpoint to scan") {
		t.Fatalf("deleted group: sent to %v, result %q", sent, ran.LastResult)
	}
	if !ran.Enabled || ran.NextRunAt == nil {
		t.Fatalf("a schedule with nobody to scan stopped: %+v", ran)
	}

	// One-off: runs once, then is off.
	soon := now.Add(time.Hour).Format(time.RFC3339)
	once := save(`{"name":"once ` + f.host + `","paths":["/srv"],"rule_ids":["` + rule.ID + `"],"agent_ids":["` + f.agent + `"],"kind":"once","run_at":"` + soon + `","enabled":true}`)
	if ran = fire(once.ID); ran.Enabled || ran.NextRunAt != nil || !reached(agents.take(), f.agent) {
		t.Fatalf("one-off: %+v", ran)
	}
	// Only all_endpoints means everybody.
	fleet := save(`{"name":"all ` + f.host + `","paths":["/srv"],"rule_ids":["` + rule.ID + `"],"all_endpoints":true,"kind":"weekly","weekday":0,"time_of_day":"03:00","enabled":true}`)
	fire(fleet.ID)
	if sent := agents.take(); !reached(sent, f.agent) || !reached(sent, other) {
		t.Fatalf("all endpoints: sent to %v", sent)
	}
}

func TestYaraScheduleRefusals(t *testing.T) {
	f := newMCPFixture(t)
	author := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	const post = "POST /api/hunt/rule-schedules"
	ok := `"name":"n","paths":["/tmp"],"agent_ids":["` + f.agent + `"],"kind":"daily","time_of_day":"03:00"`
	for _, c := range []struct{ body, want string }{
		{`{"paths":["/tmp"],"agent_ids":["` + f.agent + `"],"kind":"daily","time_of_day":"03:00"}`, "name is required"},
		{`{"name":"n","paths":[" "],"agent_ids":["` + f.agent + `"],"kind":"daily","time_of_day":"03:00"}`, "at least one path"},
		{`{"name":"n","paths":["/tmp"],"kind":"daily","time_of_day":"03:00"}`, "name the endpoints"},
		{`{` + ok + `,"all_endpoints":true}`, "not both"},
		{`{` + ok + `,"time_budget_seconds":999999}`, "time_budget_seconds"},
		{`{"name":"n","paths":["/tmp"],"agent_ids":["` + f.agent + `"],"kind":"hourly","time_of_day":"03:00"}`, ""},
		{`{"name":"n","paths":["/tmp"],"agent_ids":["` + f.agent + `"],"kind":"once"}`, "date and time"},
		{`{` + ok + `,"rule_ids":["drule-none"]}`, ""},
	} {
		if w := f.route(author, post, "", c.body); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), c.want) {
			t.Errorf("%s: %d %s", c.body, w.Code, w.Body)
		}
	}
	reader := f.user(auth.PermFleetRead)
	if w := f.route(reader, post, "", `{`+ok+`}`); w.Code != http.StatusForbidden {
		t.Errorf("without settings.manage: %d", w.Code)
	}
	if w := f.route(author, "PUT /api/hunt/rule-schedules/{id}", "ysch-none", `{`+ok+`}`); w.Code != http.StatusNotFound {
		t.Errorf("update of a schedule that is gone: %d", w.Code)
	}
	if w := f.route(author, "DELETE /api/hunt/rule-schedules/{id}", "ysch-none", ""); w.Code != http.StatusNotFound {
		t.Errorf("delete of a schedule that is gone: %d", w.Code)
	}

	// Somebody with rights over one endpoint may not schedule another's.
	other := f.online("outside")
	group := f.staticGroup(f.agent)
	scoped := f.scopedUser(group, auth.PermFleetRead, auth.PermSettingsManage)
	if w := f.route(scoped, post, "", strings.Replace(`{`+ok+`}`, f.agent, other, 1)); w.Code != http.StatusForbidden {
		t.Errorf("schedule outside management rights: %d %s", w.Code, w.Body)
	}
}

// A scan whose agent restarted never reports: it ends as failed, and a report
// that comes after all still counts.
func TestLostYaraScansAreClosed(t *testing.T) {
	f := newMCPFixture(t)
	now := time.Now()
	scan := func(status string, age time.Duration) string {
		t.Helper()
		id := idgen.New("yscan-")
		if err := f.st.CreateYaraScan(f.ctx, store.YaraScan{ID: id, AgentID: f.agent, Paths: []string{"/tmp"}, Origin: "manual", Status: status}); err != nil {
			t.Fatal(err)
		}
		mdmTestExec(t, `UPDATE yara_scans SET status = $2, requested_at = $3 WHERE id = $1`, id, status, now.Add(-age))
		return id
	}
	lost, queued, recent := scan("dispatched", yaraScanLost+time.Minute), scan("queued", yaraScanLost+time.Minute), scan("dispatched", yaraScanLost-time.Minute)
	done := scan("dispatched", yaraScanLost+time.Hour)
	if _, err := f.st.FinishYaraScan(f.ctx, f.agent, store.YaraScan{ID: done, Status: "finished"}); err != nil {
		t.Fatal(err)
	}
	f.s.closeLostYaraScans(f.ctx, now)
	want := func(id, status string) {
		t.Helper()
		got, err := f.st.GetYaraScan(f.ctx, id)
		if err != nil || got == nil || got.Status != status || (got.FinishedAt == nil) != (status == "dispatched") || (got.Error != "") != (status == "failed") {
			t.Errorf("%+v %v, want %s", got, err, status)
		}
	}
	want(lost, "failed")
	want(queued, "failed")
	want(recent, "dispatched")
	want(done, "finished")
	data, _ := json.Marshal(proto.YaraScanReport{ScanID: lost, AgentID: f.agent, FilesScanned: 3})
	if err := f.s.recordYaraReport(f.ctx, proto.SensorSnapshot{AgentID: f.agent, Data: data}); err != nil {
		t.Fatal(err)
	}
	want(lost, "finished")
}

// An agent that restarted has forgotten its scans. Cancelling one ends it
// here, or its schedule keeps waiting for a report that never comes; a report
// that was on its way still counts.
func TestCancelOfAScanTheEndpointForgot(t *testing.T) {
	f := newMCPFixture(t)
	reply := proto.AgentCommandResult{OK: true, Output: "scan started"}
	f.s.agentRequest = (&quarantineAgent{reply: func(proto.AgentCommand) (proto.AgentCommandResult, error) { return reply, nil }}).request
	rule := f.yaraRule()
	user := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	scan := func() string {
		t.Helper()
		reply.Output = "scan started"
		sc := f.s.dispatchYaraScan(f.ctx, f.agent, "test", "", "", proto.YaraScanJob{ScanID: idgen.New("yscan-"),
			Rules: []proto.YaraRuleSpec{{ID: rule.ID, Name: rule.Name, Source: rule.Source}}, Paths: []string{"/etc"}, Origin: "manual"})
		if sc.Status != "dispatched" {
			t.Fatalf("%+v", sc)
		}
		return sc.ID
	}
	cancel := func(id, output string) *store.YaraScan {
		t.Helper()
		reply.Output = output
		if w := f.route(user, "POST /api/hunt/rule-scans/{id}/cancel", id, ""); w.Code != http.StatusOK {
			t.Fatalf("cancel: %d %s", w.Code, w.Body)
		}
		sc, err := f.st.GetYaraScan(f.ctx, id)
		if err != nil || sc == nil {
			t.Fatal(err)
		}
		return sc
	}
	if sc := cancel(scan(), "scan cancelled"); sc.FinishedAt != nil {
		t.Errorf("a scan that will report was ended without it: %+v", sc)
	}
	id := scan()
	if sc := cancel(id, proto.YaraNoSuchScan); sc.Status != "cancelled" || sc.FinishedAt == nil || sc.Error == "" {
		t.Errorf("a scan the endpoint does not have: %+v", sc)
	}
	raw, _ := json.Marshal(proto.YaraScanReport{ScanID: id, AgentID: f.agent, FilesScanned: 7})
	if err := f.s.recordYaraReport(f.ctx, proto.SensorSnapshot{AgentID: f.agent, Sensor: "yara", Data: raw}); err != nil {
		t.Fatal(err)
	}
	if sc, err := f.st.GetYaraScan(f.ctx, id); err != nil || sc.Status != "finished" || sc.FilesScanned != 7 || sc.Error != "" {
		t.Errorf("the late report: %+v %v", sc, err)
	}
}
