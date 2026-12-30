package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/groups"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// dueReport stores a daily report that is due and delivers to target.
func (f *mcpFixture) dueReport(target string, dueAgo time.Duration) store.Report {
	f.t.Helper()
	rep := store.Report{ID: idgen.New("rep-"), Name: idgen.New("due-report-"), Enabled: true,
		Sections:     json.RawMessage(`[{"title":"Endpoints","source":"endpoints"}]`),
		ScheduleKind: "daily", TimeOfDay: "03:00", Destination: "webhook", Target: target, UpdatedBy: "t"}
	due := time.Now().UTC().Add(-dueAgo).Truncate(time.Microsecond)
	if err := f.st.UpsertReport(f.ctx, rep, &due); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteReport(context.Background(), rep.ID) })
	return rep
}

func (f *mcpFixture) allowLocalWebhooks() {
	f.t.Helper()
	if err := f.st.SetSetting(f.ctx, settingWebhookAllowedHosts, "127.0.0.1", "t"); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.SetSetting(context.Background(), settingWebhookAllowedHosts, "", "t") })
}

// Several reports come due in the same minute and are sent one after the
// other, which takes time. One that somebody pauses, edits or deletes while
// an earlier one is on its way is not sent as it was.
func TestDueReportChangedMeanwhileIsNotSent(t *testing.T) {
	for _, change := range []string{"paused", "rescheduled", "deleted"} {
		t.Run(change, func(t *testing.T) {
			f := newMCPFixture(t)
			f.allowLocalWebhooks()
			var second store.Report
			var sent atomic.Int32
			later := time.Now().UTC().Add(48 * time.Hour).Truncate(time.Microsecond)
			hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/second" {
					sent.Add(1)
					return
				}
				edited := second
				var err error
				switch change {
				case "paused":
					edited.Enabled = false
					err = f.st.UpsertReport(f.ctx, edited, &later)
				case "rescheduled":
					err = f.st.UpsertReport(f.ctx, edited, &later)
				case "deleted":
					err = f.st.DeleteReport(f.ctx, edited.ID)
				}
				if err != nil {
					t.Error(err)
				}
			}))
			defer hook.Close()
			f.dueReport(hook.URL+"/first", 2*time.Hour)
			second = f.dueReport(hook.URL+"/second", time.Hour)

			f.s.runDueReports(f.ctx)
			if n := sent.Load(); n != 0 {
				t.Errorf("a report %s before its turn was sent %d time(s)", change, n)
			}
			got, err := f.st.GetReport(f.ctx, second.ID)
			if err != nil {
				t.Fatal(err)
			}
			if change == "deleted" {
				return
			}
			if got == nil || got.NextRunAt == nil || !got.NextRunAt.Equal(later) {
				t.Errorf("the new next run was overwritten: %+v", got)
			}
		})
	}
}

// A delivery that fails is recorded on the report without putting back the
// schedule the report had when it started.
func TestFailedReportKeepsAnEditMadeWhileItRan(t *testing.T) {
	f := newMCPFixture(t)
	f.allowLocalWebhooks()
	var rep store.Report
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		edited := rep
		edited.ScheduleKind, edited.TimeOfDay = "", ""
		if err := f.st.UpsertReport(f.ctx, edited, nil); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer hook.Close()
	rep = f.dueReport(hook.URL, time.Hour)

	f.s.runDueReports(f.ctx)
	got, err := f.st.GetReport(f.ctx, rep.ID)
	if err != nil || got == nil {
		t.Fatalf("read back: %v %v", got, err)
	}
	if got.NextRunAt != nil {
		t.Errorf("a report whose schedule was removed is due again at %v", got.NextRunAt)
	}
	if !strings.Contains(got.LastError, "delivery failed") || got.LastRunAt == nil {
		t.Errorf("the failure was not recorded: %q, last run %v", got.LastError, got.LastRunAt)
	}
}

// A one-time software schedule that has run does not run again because
// somebody renamed it or ticked Enabled with its old date still in the form.
func TestSpentOneTimeSoftwareScheduleIsNotRearmed(t *testing.T) {
	f := newMCPFixture(t)
	who := f.user(auth.PermFleetRead, auth.PermDeployManage)
	pkg := store.SoftwarePackage{ID: idgen.New("pkg-"), Name: idgen.New("once-pkg-"), Kind: store.KindAction,
		Commands: map[string]store.SoftwareOps{"linux": {Install: "true"}}}
	if _, err := f.st.UpsertSoftwarePackage(f.ctx, pkg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteSoftwarePackage(context.Background(), pkg.ID) })

	ranFor := time.Now().UTC().Add(-24 * time.Hour).Truncate(time.Minute)
	saved, err := f.st.UpsertScheduledAction(f.ctx, store.ScheduledAction{ID: idgen.New("sch-"), Name: "Once", PackageID: pkg.ID,
		Operation: "run", Kind: "once", RunAt: &ranFor, TimeOfDay: "03:00", Enabled: true, NextRunAt: &ranFor, TargetAgent: f.agent})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteScheduledAction(context.Background(), saved.ID) })
	if ok, err := f.st.MarkScheduledActionRun(f.ctx, saved.ID, &ranFor, ranFor.Add(30*time.Second), nil); err != nil || !ok {
		t.Fatalf("book the run: %v %v", ok, err)
	}
	save := func(name string, enabled bool, at time.Time) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(map[string]any{"name": name, "package_id": pkg.ID, "operation": "run", "kind": "once",
			"run_at": at, "enabled": enabled, "target_agent": f.agent})
		return f.route(who, "PUT /api/schedules/{id}", saved.ID, string(raw))
	}
	due := func() bool {
		list, err := f.st.DueScheduledActions(f.ctx, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range list {
			if a.ID == saved.ID {
				return true
			}
		}
		return false
	}

	if w := save("Once", true, ranFor); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "already run") {
		t.Errorf("enabling it with the date it ran at: %d %s", w.Code, w.Body)
	}
	if due() {
		t.Error("the schedule is due again at once")
	}
	if w := save("Renamed", false, ranFor); w.Code != http.StatusOK {
		t.Errorf("renaming it while disabled: %d %s", w.Code, w.Body)
	}
	got, err := f.st.GetScheduledAction(f.ctx, saved.ID)
	if err != nil || got == nil {
		t.Fatal(got, err)
	}
	if got.Name != "Renamed" || got.NextRunAt != nil {
		t.Errorf("after the rename: %q, next run %v; want no next run", got.Name, got.NextRunAt)
	}
	next := time.Now().UTC().Add(time.Hour).Truncate(time.Minute)
	if w := save("Again", true, next); w.Code != http.StatusOK {
		t.Errorf("a new time still to come: %d %s", w.Code, w.Body)
	}
	if got, _ = f.st.GetScheduledAction(f.ctx, saved.ID); got == nil || !got.Enabled || got.NextRunAt == nil || !got.NextRunAt.Equal(next) {
		t.Errorf("not armed for the new time: %+v", got)
	}
}

// The same for a scheduled YARA scan.
func TestSpentOneTimeYaraScheduleIsNotRearmed(t *testing.T) {
	f := newMCPFixture(t)
	who := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	f.yaraRule()
	ranFor := time.Now().UTC().Add(-24 * time.Hour).Truncate(time.Minute)
	saved, err := f.st.CreateYaraSchedule(f.ctx, store.YaraSchedule{ID: idgen.New("ysch-"), Name: "Once", Paths: []string{"/srv"},
		AgentIDs: []string{f.agent}, Kind: "once", RunAt: &ranFor, TimeOfDay: "03:00", Enabled: true, NextRunAt: &ranFor})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.st.DeleteYaraSchedule(context.Background(), saved.ID) })
	if ok, err := f.st.BookYaraSchedule(f.ctx, saved.ID, &ranFor, ranFor.Add(30*time.Second), nil); err != nil || !ok {
		t.Fatalf("book the run: %v %v", ok, err)
	}
	save := func(enabled bool) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(map[string]any{"name": "Renamed", "paths": []string{"/srv"}, "agent_ids": []string{f.agent},
			"kind": "once", "run_at": ranFor, "enabled": enabled})
		return f.route(who, "PUT /api/hunt/rule-schedules/{id}", saved.ID, string(raw))
	}
	if w := save(true); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "already run") {
		t.Errorf("enabling it with the date it ran at: %d %s", w.Code, w.Body)
	}
	if w := save(false); w.Code != http.StatusOK {
		t.Errorf("renaming it while disabled: %d %s", w.Code, w.Body)
	}
	got, err := f.st.GetYaraSchedule(f.ctx, saved.ID)
	if err != nil || got == nil {
		t.Fatal(got, err)
	}
	if got.Name != "Renamed" || got.NextRunAt != nil {
		t.Errorf("after the rename: %q, next run %v; want no next run", got.Name, got.NextRunAt)
	}
}

// An endpoint that leaves a policy's group stops counting as failing it.
func TestEnforceResultsFollowTheGroup(t *testing.T) {
	f := newEnforceQuarantineFixture(t)
	other := f.current(f.online("enfg"))
	group := f.staticGroup(f.agent, other)
	p := f.policy(group, "")
	members := func(ids ...string) {
		t.Helper()
		g, err := f.st.GetComputerGroup(f.ctx, group)
		if err != nil || g == nil {
			t.Fatal(g, err)
		}
		g.MemberIDs = ids
		if _, err := f.st.UpsertComputerGroup(f.ctx, *g); err != nil {
			t.Fatal(err)
		}
	}
	standing := func() map[string]int {
		t.Helper()
		rows, err := f.st.ListEnforceResults(f.ctx, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]int{}
		for _, r := range rows {
			out[r.AgentID] = r.ConsecutiveFailures
		}
		return out
	}
	run := func(only ...string) {
		t.Helper()
		if _, err := f.s.runEnforcePolicyOn(f.ctx, f.stored(p.ID), "scheduler", only); err != nil {
			t.Fatal(err)
		}
	}

	run()
	if got := standing(); len(got) != 2 {
		t.Fatalf("both endpoints should have a result: %v", got)
	}
	members(f.agent)
	run(f.agent)
	if got := standing(); len(got) != 2 {
		t.Errorf("a run on one endpoint touched another's result: %v", got)
	}
	run()
	if got := standing(); len(got) != 1 || got[f.agent] != 3 {
		t.Errorf("after an endpoint left the group: %v, want only %s with its 3 failures", got, f.agent)
	}
	// Offline is not gone.
	f.s.live.staleAfter = time.Nanosecond
	run()
	if got := standing(); len(got) != 1 || got[f.agent] != 3 {
		t.Errorf("an offline endpoint lost its result, or was not offline: %v", got)
	}
	members()
	run()
	if got := standing(); len(got) != 0 {
		t.Errorf("an emptied group still has results: %v", got)
	}
	// Three failed fixes are three failed fixes, also for a playbook that
	// runs the policy outside the group or after the endpoint comes back.
	if counts, err := f.st.EnforceFailureCounts(f.ctx, p.ID); err != nil || counts[f.agent]["set-1"] != 3 {
		t.Errorf("leaving the group started the failure count over: %v (%v)", counts, err)
	}
	f.s.live.staleAfter = time.Hour
	members(f.agent)
	f.result.State = "drifted" // what an agent answers that is not asked to fix it
	run()
	if got := standing(); len(got) != 1 || got[f.agent] != 3 {
		t.Errorf("after coming back: %v, want its 3 failures and no new attempt", got)
	}
}

// Deleting the group leaves the policy targeting nothing, with no results.
func TestEnforceResultsGoWithADeletedGroup(t *testing.T) {
	f := newEnforceQuarantineFixture(t)
	group := f.staticGroup(f.agent)
	p := f.policy(group, "")
	if _, err := f.s.runEnforcePolicy(f.ctx, f.stored(p.ID), "scheduler"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.st.DeleteComputerGroupAndOrphans(f.ctx, group); err != nil {
		t.Fatal(err)
	}
	if rows, err := f.st.ListEnforceResults(f.ctx, p.ID); err != nil || len(rows) != 0 {
		t.Errorf("%d result(s) left for a policy that targets nothing (%v)", len(rows), err)
	}
	// One whose group went before results did.
	if _, err := f.st.RecordEnforceResult(f.ctx, store.EnforceResult{AgentID: f.agent, PolicyID: p.ID, SettingID: "set-1", State: "failed"}, nil); err != nil {
		t.Fatal(err)
	}
	f.s.runAllEnforcePolicies(f.ctx)
	if rows, err := f.st.ListEnforceResults(f.ctx, p.ID); err != nil || len(rows) != 0 {
		t.Errorf("the next pass left %d result(s) (%v)", len(rows), err)
	}
}

// Two benchmarks whose names only differ in characters an ID cannot hold,
// or after its sixtieth, are two benchmarks.
func TestImportedBenchmarksWithSimilarNamesStayApart(t *testing.T) {
	f := newMCPFixture(t)
	who := f.user(auth.PermFleetRead, auth.PermDeployManage)
	sca := "checks:\n  - id: 1\n    title: \"One\"\n    condition: all\n    rules:\n      - 'f:/etc/passwd'\n"
	imp := func(name string) string {
		t.Helper()
		i := -1
		for j, e := range f.s.routeLog.entries {
			if e.Pattern == "POST /api/compliance/import" {
				i = j
			}
		}
		r := httptest.NewRequest("POST", "/api/compliance/import?os=linux&name="+url.QueryEscape(name), strings.NewReader(sca))
		w := httptest.NewRecorder()
		f.s.routeLog.entries[i].Handler.ServeHTTP(w, r.WithContext(auth.WithUser(f.ctx, who)))
		var out importPolicyResponse
		if raw, _ := io.ReadAll(w.Body); w.Code != http.StatusOK || json.Unmarshal(raw, &out) != nil {
			t.Fatalf("import %q: %d %s", name, w.Code, raw)
		}
		t.Cleanup(func() { _ = f.st.DeleteCompliancePolicy(context.Background(), out.PolicyID) })
		return out.PolicyID
	}
	tag := strings.ReplaceAll(idgen.New(""), "-", "")[:8]
	long := tag + " Center for Internet Security Benchmark for Distribution Independent Linux "
	for _, pair := range [][2]string{
		{long + "Level 1", long + "Level 2"},
		{tag + " 基準", tag + " 標準"},
		{tag + " C++", tag + " C"},
	} {
		a, b := imp(pair[0]), imp(pair[1])
		if a == b {
			t.Errorf("%q replaced %q", pair[1], pair[0])
			continue
		}
		for i, id := range []string{a, b} {
			got, err := f.st.GetCompliancePolicy(f.ctx, id)
			if err != nil || got == nil || got.Name != pair[i] {
				t.Errorf("%s holds %+v (%v), want %q", id, got, err, pair[i])
			}
		}
		// Importing a newer file under the same name still updates it.
		if again := imp(pair[0]); again != a {
			t.Errorf("%q imported again is %s, was %s", pair[0], again, a)
		}
		if again := imp(pair[1]); again != b {
			t.Errorf("%q imported again is %s, was %s", pair[1], again, b)
		}
	}
}

// A CEF event is one line. A check's detail is often several.
func TestCEFKeepsAnEventOnOneLine(t *testing.T) {
	line := cefLine("compliance", map[string]any{"detail": "first\nsecond\r\nthird=3", "hostname": "web-01"})
	if strings.ContainsAny(line, "\r\n") {
		t.Fatalf("the event is broken over lines: %q", line)
	}
	if !strings.Contains(line, `detail=first\nsecond\nthird\=3 hostname=web-01`) {
		t.Errorf("unexpected encoding: %q", line)
	}
}

// The rule editor offers the attributes somebody defined, and a rule on one
// can be saved with each operator it offers.
func TestGroupEditorOffersAttributes(t *testing.T) {
	f := newMCPFixture(t)
	who := f.user(auth.PermFleetRead)
	name := "tag_" + strings.ReplaceAll(idgen.New(""), "-", "")[:8]
	a := store.AssetAttribute{ID: idgen.New("attr-"), Name: name, Label: "Asset tag", Kind: "number", CreatedBy: "t"}
	if err := f.st.UpsertAssetAttribute(f.ctx, a); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteAssetAttribute(context.Background(), a.ID) })
	w := f.route(who, "GET /api/groups", "", "")
	var out listComputerGroupsResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	for _, field := range out.Fields {
		if field.Field != "attr."+name {
			continue
		}
		for _, op := range field.Ops {
			if err := (groups.Rule{Field: field.Field, Op: op, Value: "104"}).Validate(); err != nil {
				t.Errorf("%s: %v", op, err)
			}
		}
		return
	}
	t.Errorf("attr.%s is not among the fields offered", name)
}
