package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// leftOut is a signed-in administrator who calls the API from a script.
type leftOut struct {
	*softwareRolloutFixture
	s     *Server
	admin *store.User
	group string
}

func newLeftOut(t *testing.T) *leftOut {
	f := newSoftwareRolloutFixture(t)
	admin := *f.author
	admin.IsAdmin = true
	g := store.ComputerGroup{ID: idgen.New("cgrp-"), Name: idgen.New("left out "), Kind: "static", MatchMode: "all",
		MemberIDs: []string{}}
	if _, err := f.st.UpsertComputerGroup(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.exec(`DELETE FROM computer_groups WHERE id = $1`, g.ID) })
	return &leftOut{softwareRolloutFixture: f, s: f.server(), admin: &admin, group: g.ID}
}

// save sends body and answers what it got.
func (f *leftOut) save(route, id, body string) string {
	f.t.Helper()
	method, _, _ := strings.Cut(route, " ")
	rec := serveGated(f.s, route, method, "/", body, f.admin, map[string]string{"id": id})
	if rec.Code >= 300 {
		f.t.Fatalf("%s %s: %d %s", route, body, rec.Code, rec.Body)
	}
	return rec.Body.String()
}

func (f *leftOut) on(table, column, id string) bool {
	f.t.Helper()
	return f.count(`SELECT count(*) FROM `+table+` WHERE id = $1 AND `+column, id) == 1
}

// Scripts leave fields out. A save that does not mention "enabled" switched
// the object off, or a stopped one back on.
func TestSavedWithoutEnabled(t *testing.T) {
	f := newLeftOut(t)
	ctx := context.Background()
	wl := store.Watchlist{ID: idgen.New("wl-"), Name: idgen.New("left out "), Paths: []string{}, RegistryKeys: []string{}}
	if err := f.st.UpsertWatchlist(ctx, wl); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteWatchlist(ctx, wl.ID) })
	playbook := idgen.New("pb-")
	if err := f.st.UpsertPlaybook(ctx, store.Playbook{ID: playbook, Name: "left out", Steps: json.RawMessage("[]"), Enabled: true}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeletePlaybook(ctx, playbook) })
	tools := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSONResponse(w, map[string]any{"diagnostics": map[string]any{"linux": []any{}}})
	}))
	t.Cleanup(tools.Close)
	f.s.cfg.ScriptToolsURL = tools.URL
	pkg, group := f.commandPackage(), `"group_ids":["`+f.group+`"]`

	const revealRule = `"pattern_ids":["credit_card"],"roots":{"linux":["/srv"]}`
	for _, c := range []struct {
		route, table, body string
		off                bool // a new one is off
	}{
		{"/api/maintenance-windows", "maintenance_windows", `"start_time":"02:00","duration_minutes":60,"weekdays":[1],` + group, false},
		{"/api/clients/profiles", "client_profiles", group, false},
		{"/api/hunt/signals", "signals", `"expression":"file.path starts with '/etc/cron'"`, false},
		{"/api/integrity/monitors", "integrity_monitors", `"watchlist_id":"` + wl.ID + `",` + group, false},
		{"/api/integrity/labels", "integrity_labels", `"criteria":{"path_prefix":"/usr/"}`, false},
		{"/api/patch-policies", "patch_policies", `"kind":"block","rules":{"os":["linux"],"name_patterns":["linux-image-*"]},` + group, false},
		{"/api/certificates/managed", "managed_certs", `"agent_id":"` + f.ids[0] + `","names":["a.example.com"],"cert_path":"/etc/a.pem","key_path":"/etc/a.key","ca":"private","approval":"approve","renew_days":30`, false},
		{"/api/jump/policies", "jump_policies", group, false},
		{"/api/hunt/rule-schedules", "yara_schedules", `"paths":["/tmp/x"],"kind":"daily","time_of_day":"03:00","agent_ids":["` + f.ids[0] + `"]`, false},
		{"/api/connect/exports", "export_configs", `"source":"endpoints","destination":"file","target":"left-out.json"`, false},
		{"/api/reports", "reports", `"sections":[{"source":"endpoints"}]`, false},
		{"/api/playbooks", "playbooks", `"steps":[{"name":"look","kind":"package","package_id":"` + pkg + `","operation":"install"}]`, false},
		{"/api/enforce/policies", "enforce_policies", `"os":"linux","settings":[{"name":"x","rules":["p:chronyd"]}]`, false},
		{"/api/schedules", "scheduled_actions", `"package_id":"` + pkg + `","kind":"daily","agent_ids":["` + f.ids[0] + `"]`, false},
		{"/api/schedules", "scheduled_actions", `"package_id":"` + pkg + `","kind":"daily"`, true},
		{"/api/reveal/rules", "reveal_rules", revealRule + `,` + group, false},
		{"/api/reveal/rules", "reveal_rules", revealRule, true},
		{"/api/sensors/custom", "custom_sensors", `"commands":{"linux":"echo hi"}`, false},
		{"/api/patches/probes", "patch_probes", `"kind":"tcp","target":"localhost:22",` + group, false},
		{"/api/backup-sources", "backup_sources", `"kind":"pbs","url":"https://pbs.example.invalid:8007","token_id":"a@pbs!b","secret":"c"`, false},
		{"/api/admin/integrations", "integrations", `"kind":"slack","config":{"url":"https://hooks.example.invalid/x"}`, false},
		{"/api/playbook-triggers", "playbook_triggers", `"playbook_id":"` + playbook + `","kind":"event","severity":"critical"`, true},
	} {
		t.Run(c.route, func(t *testing.T) {
			f.t = t
			body := func(more string) string {
				return `{"name":"` + idgen.New("left out ") + `",` + c.body + more + `}`
			}
			m := regexp.MustCompile(`"id":"([^"]+)"`).FindStringSubmatch(f.save("POST "+c.route, "", body("")))
			if m == nil {
				t.Fatal("no id in the answer")
			}
			id := m[1]
			t.Cleanup(func() { f.exec(`DELETE FROM `+c.table+` WHERE id = $1`, id) })
			if f.on(c.table, "enabled", id) == c.off {
				t.Errorf("a new one is on: %v", !c.off)
			}
			update, own := "PUT "+c.route+"/{id}", ""
			if c.table == "reveal_rules" {
				update, own = "POST "+c.route, `,"id":"`+id+`"`
			}
			for _, on := range []bool{false, true} {
				f.save(update, id, body(fmt.Sprintf(`%s,"enabled":%v`, own, on)))
				if f.on(c.table, "enabled", id) != on {
					t.Errorf("enabled: %v was not saved", on)
				}
				f.save(update, id, body(own))
				if f.on(c.table, "enabled", id) != on {
					t.Errorf("an update that does not mention it changed enabled from %v", on)
				}
			}
		})
	}
}

// The same goes for what an integration is sent; a save that only renamed one
// put it back to alerts of warning and up.
func TestIntegrationSavedWithoutEvents(t *testing.T) {
	f := newLeftOut(t)
	const route = "/api/admin/integrations"
	name := idgen.New("left out ")
	body := `{"name":"` + name + `","kind":"slack","config":{"url":"https://hooks.example.invalid/x"}`
	find := func() store.Integration {
		t.Helper()
		list, err := f.st.ListIntegrations(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, in := range list {
			if in.Name == name {
				return in
			}
		}
		t.Fatal("not saved")
		return store.Integration{}
	}
	f.save("POST "+route, "", body+`,"events":["audit","expiry"],"min_severity":"critical"}`)
	in := find()
	t.Cleanup(func() { _ = f.st.DeleteIntegration(context.Background(), in.ID) })
	f.save("PUT "+route+"/{id}", in.ID, body+`}`)
	if now := find(); !slices.Equal(now.Events, in.Events) || now.MinSeverity != "critical" {
		t.Errorf("it is sent %v from %s now, not %v from critical", now.Events, now.MinSeverity, in.Events)
	}
	f.save("PUT "+route+"/{id}", in.ID, body+`,"events":["alert"],"min_severity":"info"}`)
	if now := find(); !slices.Equal(now.Events, []string{"alert"}) || now.MinSeverity != "info" {
		t.Errorf("the change was not saved: %+v", now)
	}
	if rec := serveGated(f.s, "PUT "+route+"/{id}", "PUT", "/", body+`}`, f.admin, map[string]string{"id": "int-none"}); rec.Code != http.StatusNotFound {
		t.Errorf("updating one that does not exist: %d", rec.Code)
	}
}

// A Reveal rule set hands its switch to its rules.
func TestRevealRuleSetSavedWithoutEnabled(t *testing.T) {
	f := newLeftOut(t)
	rule := store.RevealRule{ID: idgen.New("rvl-"), Name: "left out", PatternIDs: []string{"credit_card"}, Roots: map[string][]string{"linux": {"/srv"}}}
	if err := f.st.UpsertRevealRule(context.Background(), rule); err != nil {
		t.Fatal(err)
	}
	body := `{"name":"left out","rule_ids":["` + rule.ID + `"],"group_ids":["` + f.group + `"]}`
	id := regexp.MustCompile(`rset-[^"]+`).FindString(f.save("POST /api/reveal/rule-sets", "", body))
	t.Cleanup(func() {
		f.exec(`DELETE FROM reveal_rule_sets WHERE id = $1`, id)
		f.exec(`DELETE FROM reveal_rules WHERE id = $1`, rule.ID)
	})
	if !f.on("reveal_rules", "enabled", rule.ID) {
		t.Error("a new set switched its rule off")
	}
	f.save("PUT /api/reveal/rule-sets/{id}", id, body)
	if !f.on("reveal_rules", "enabled", rule.ID) {
		t.Error("renaming the set switched its rule off")
	}
	whole := strings.Replace(body, f.group, "", 1)
	whole = strings.Replace(whole, `[""]`, `[]`, 1)
	other := regexp.MustCompile(`rset-[^"]+`).FindString(f.save("POST /api/reveal/rule-sets", "", whole))
	t.Cleanup(func() { f.exec(`DELETE FROM reveal_rule_sets WHERE id = $1`, other) })
	if f.on("reveal_rules", "enabled", rule.ID) {
		t.Error("a new set without groups scans every endpoint unasked")
	}
}

// Without "enabled" the limit was saved switched off, and the module could
// act on the whole fleet.
func TestActionGroupSavedWithoutEnabled(t *testing.T) {
	f := newLeftOut(t)
	t.Cleanup(func() { f.exec(`DELETE FROM action_groups WHERE module = 'reveal'`) })
	save := func(more string) bool {
		t.Helper()
		var out store.ActionGroup
		if err := json.Unmarshal([]byte(f.save("POST /api/action-groups", "", `{"module":"reveal","group_ids":["`+f.group+`"]`+more+`}`)), &out); err != nil {
			t.Fatal(err)
		}
		return out.Enabled
	}
	if !save("") {
		t.Error("a new limit does not hold")
	}
	if save(`,"enabled":false`) || save("") {
		t.Error("a limit that was lifted is back")
	}
	if !save(`,"enabled":true`) || !save("") {
		t.Error("a save that does not mention it lifted the limit")
	}
}

// Renaming a jump policy lifted its approval and its reason.
func TestJumpPolicyKeepsWhatItAsksFor(t *testing.T) {
	f := newLeftOut(t)
	var p store.JumpPolicy
	save := func(route, body string) {
		t.Helper()
		out := f.save(route, p.ID, body)
		p = store.JumpPolicy{}
		if err := json.Unmarshal([]byte(out), &p); err != nil {
			t.Fatal(err)
		}
	}
	scope := `,"group_ids":["` + f.group + `"]`
	save("POST /api/jump/policies", `{"name":"a"`+scope+`,"max_minutes":10}`)
	t.Cleanup(func() { f.exec(`DELETE FROM jump_policies WHERE id = $1`, p.ID) })
	if !p.RequireApproval || !p.RequireReason {
		t.Errorf("a new policy asks for nothing: %+v", p)
	}
	save("PUT /api/jump/policies/{id}", `{"name":"b"`+scope+`}`)
	if !p.RequireApproval || !p.RequireReason || p.MaxMinutes != 10 || !p.Enabled {
		t.Errorf("a rename changed the policy: %+v", p)
	}
	save("PUT /api/jump/policies/{id}", `{"name":"b"`+scope+`,"require_approval":false}`)
	if p.RequireApproval || !p.RequireReason {
		t.Errorf("what was sent was not saved: %+v", p)
	}
}

// Saving a private dashboard without "shared" showed it to everybody.
func TestPrivateDashboardStaysPrivate(t *testing.T) {
	f := newLeftOut(t)
	var d store.Dashboard
	for _, c := range []struct{ route, body string }{
		{"POST /api/dashboards", `{"name":"left out","shared":false,"panels":[]}`},
		{"PUT /api/dashboards/{id}", `{"name":"left out 2","panels":[]}`},
	} {
		if err := json.Unmarshal([]byte(f.save(c.route, d.ID, c.body)), &d); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.exec(`DELETE FROM dashboards WHERE id = $1`, d.ID) })
		if d.Shared {
			t.Errorf("%s: the dashboard is shared", c.route)
		}
	}
}

// Saving one setting switched the others off.
func TestSettingsLeftOutStay(t *testing.T) {
	f := newLeftOut(t)
	ctx := context.Background()
	keys := []string{settingSaaS, settingThreatAutoRemediation, settingAIEnabled, settingAISelfHostedOnly, settingAIKeepDays}
	for _, k := range keys {
		was, _ := f.st.GetSetting(ctx, k)
		t.Cleanup(func() { _ = f.st.SetSetting(ctx, k, was, "test") })
	}
	for _, c := range []struct{ route, all, one, want string }{
		{"PUT /api/saas/settings", `{"enabled":true,"retention_days":200,"extension_id":"abcdefghijklmnopabcdefghijklmnop","group_ids":["` + f.group + `"]}`,
			`{"score_drop":25}`, `"enabled":true.*"retention_days":200.*"extension_id":"abcdefghijklmnopabcdefghijklmnop".*"score_drop":25`},
		{"PUT /api/threat-settings", `{"enabled":true,"after_days":3,"restart_mode":"if_required","restart_warn_minutes":30,"overdue_alerts":true}`,
			`{"after_days":7}`, `"enabled":true,"after_days":7,"restart_mode":"if_required","restart_warn_minutes":30,"overdue_alerts":true`},
		{"PUT /api/ai/settings", `{"enabled":true,"self_hosted_only":true,"conversation_days":40}`,
			`{"conversation_days":50}`, `"enabled":true,"self_hosted_only":true,"conversation_days":50`},
	} {
		f.save(c.route, "", c.all)
		if got := f.save(c.route, "", c.one); !regexp.MustCompile(c.want).MatchString(got) {
			t.Errorf("%s: %s", c.route, got)
		}
	}
}

// Renaming a token that was limited to AI clients opened the whole API to it.
func TestTokenKeepsItsLimits(t *testing.T) {
	f := newLeftOut(t)
	out := f.save("POST /api/admin/tokens", "", `{"name":"left out","permissions":["fleet.read"],"mcp_only":true,"approval_exempt":true}`)
	id := regexp.MustCompile(`tok-[^"]+`).FindString(out)
	t.Cleanup(func() { f.exec(`DELETE FROM api_tokens WHERE id = $1`, id) })
	const update = "PUT /api/admin/tokens/{id}"
	f.save(update, id, `{"name":"renamed","permissions":["fleet.read"]}`)
	if !f.on("api_tokens", "mcp_only", id) || !f.on("api_tokens", "approval_exempt", id) {
		t.Error("a rename changed what the token may do")
	}
	f.save(update, id, `{"name":"renamed","permissions":["fleet.read"],"mcp_only":false,"approval_exempt":false}`)
	if f.on("api_tokens", "mcp_only", id) || f.on("api_tokens", "approval_exempt", id) {
		t.Error("what was sent was not saved")
	}
	if rec := serveGated(f.s, update, http.MethodPut, "/", `{"name":"renamed","permissions":[]}`, f.admin, map[string]string{"id": id}); rec.Code != http.StatusBadRequest {
		t.Errorf("a token without permissions: %d", rec.Code)
	}
}

// Leaving the groups out of an update dropped them, and none means every
// endpoint.
func TestGroupsLeftOutStay(t *testing.T) {
	f := newLeftOut(t)
	group := `"group_ids":["` + f.group + `"]`
	pkg := f.commandPackage()
	for _, c := range []struct{ route, table, column, body string }{
		{"/api/maintenance-windows", "maintenance_windows", "group_ids", `"start_time":"02:00","duration_minutes":60,"weekdays":[1]`},
		{"/api/clients/profiles", "client_profiles", "group_ids", `"description":"x"`},
		{"/api/patch-policies", "patch_policies", "group_ids", `"kind":"block","rules":{"os":["linux"],"name_patterns":["linux-image-*"]}`},
		{"/api/jump/policies", "jump_policies", "group_ids", `"max_minutes":10`},
		{"/api/schedules", "scheduled_actions", "group_ids", `"package_id":"` + pkg + `","kind":"daily"`},
		{"/api/reveal/rules", "reveal_rules", "group_ids", `"pattern_ids":["credit_card"],"roots":{"linux":["/srv"]}`},
	} {
		t.Run(c.route, func(t *testing.T) {
			f.t = t
			name := idgen.New("left out ")
			m := regexp.MustCompile(`"id":"([^"]+)"`).FindStringSubmatch(f.save("POST "+c.route, "", `{"name":"`+name+`",`+c.body+`,`+group+`}`))
			if m == nil {
				t.Fatal("no id in the answer")
			}
			id := m[1]
			t.Cleanup(func() { f.exec(`DELETE FROM `+c.table+` WHERE id = $1`, id) })
			update, own := "PUT "+c.route+"/{id}", ""
			if c.table == "reveal_rules" {
				update, own = "POST "+c.route, `,"id":"`+id+`"`
			}
			has := c.column + `::text LIKE '%` + f.group + `%'`
			f.save(update, id, `{"name":"`+name+`",`+c.body+own+`}`)
			if !f.on(c.table, has, id) {
				t.Error("an update that does not mention the groups dropped them")
			}
			f.save(update, id, `{"name":"`+name+`",`+c.body+own+`,"group_ids":[]}`)
			if f.on(c.table, has, id) {
				t.Error("an empty list was not saved")
			}
		})
	}
}

func TestEnforceGroupLeftOut(t *testing.T) {
	f := newLeftOut(t)
	const route = "POST /api/enforce/policies"
	id := idgen.New("enf-")
	t.Cleanup(func() { f.exec(`DELETE FROM enforce_policies WHERE id = $1`, id) })
	body := func(more string) string {
		return `{"id":"` + id + `","name":"left out ` + id + `","os":"linux","settings":[{"name":"x","rules":["p:chronyd"]}]` + more + `}`
	}
	f.save(route, "", body(`,"group_id":"`+f.group+`"`))
	f.save(route, "", body(""))
	if !f.on("enforce_policies", `group_id = '`+f.group+`'`, id) {
		t.Error("an update that does not mention the group covers every endpoint")
	}
	f.exec(`UPDATE enforce_policies SET group_id = NULL, group_deleted = true WHERE id = $1`, id)
	if rec := serveGated(f.s, route, http.MethodPost, "/", body(""), f.admin, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("a policy whose group was deleted: %d %s", rec.Code, rec.Body)
	}
	if !f.on("enforce_policies", "group_deleted", id) {
		t.Error("the refused save covers every endpoint")
	}
	f.save(route, "", body(`,"group_id":""`))
	if f.on("enforce_policies", "group_deleted", id) {
		t.Error("choosing every endpoint was not saved")
	}
}

// A run of a command package ended without the event integrations get, and a
// published one counted each endpoint twice.
func TestPackageRunsAreAnnouncedOnce(t *testing.T) {
	f := newLeftOut(t)
	ctx := context.Background()
	drain := func() []integrationEvent {
		var out []integrationEvent
		for {
			select {
			case ev := <-f.s.integrations().queue:
				out = append(out, ev)
			default:
				return out
			}
		}
	}
	run := func(agents int) string {
		id := idgen.New("run-")
		if err := f.st.RecordPatchJobRun(ctx, store.PatchJobRun{ID: id, ScheduleName: "left out", TargetDesc: "t", AgentCount: agents, TriggeredBy: "test"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			f.exec(`DELETE FROM agent_actions WHERE run_id = $1`, id)
			f.exec(`DELETE FROM patch_job_runs WHERE id = $1`, id)
		})
		return id
	}
	listed := func(id string) bool {
		ids, err := f.st.UnannouncedRunIDs(ctx, time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return slices.Contains(ids, id)
	}

	id := run(2)
	actions := []store.AgentAction{
		{ID: idgen.New("act-"), AgentID: f.ids[0], RunID: id, Kind: "software_install", Summary: "t", RequestedBy: "test"},
		{ID: idgen.New("act-"), AgentID: f.ids[1], RunID: id, Kind: "software_install", Summary: "t", RequestedBy: "test"},
	}
	if err := f.st.QueueAgentActions(ctx, actions); err != nil {
		t.Fatal(err)
	}
	if err := f.st.FinishAgentAction(ctx, f.ids[0], actions[0].ID, "succeeded", ""); err != nil {
		t.Fatal(err)
	}
	f.s.announceRunCompleted(ctx, id)
	if evs := drain(); len(evs) != 0 || listed(id) {
		t.Fatalf("announced while one endpoint waits: %+v", evs)
	}
	if err := f.st.FinishAgentAction(ctx, f.ids[1], actions[1].ID, "no_response", ""); err != nil {
		t.Fatal(err)
	}
	if !listed(id) {
		t.Error("the sweep does not find the finished run")
	}
	f.s.announceRunCompleted(ctx, id)
	f.s.announceRunCompleted(ctx, id)
	if evs := drain(); len(evs) != 1 || evs[0].Outcome != "partial" || !strings.Contains(evs[0].Body, "1 of 2 succeeded · 1 no response") {
		t.Fatalf("command package run: %+v", evs)
	}

	pub := run(1)
	pkg, rev := f.publishedPackage()
	job := proto.DeployJob{ID: idgen.New("act-"), RunID: pub, AgentID: f.ids[0], PackageID: pkg, RevisionID: rev, Operation: "install"}
	if err := f.s.persistDeployJob(ctx, job, "t", "test"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.exec(`DELETE FROM deploy_jobs WHERE run_id = $1`, pub) })
	if err := f.st.UpdateDeployJob(ctx, job.ID, job.AgentID, "succeeded", ""); err != nil {
		t.Fatal(err)
	}
	if err := f.st.FinishAgentAction(ctx, job.AgentID, job.ID, "succeeded", ""); err != nil {
		t.Fatal(err)
	}
	f.s.announceRunCompleted(ctx, pub)
	if evs := drain(); len(evs) != 1 || !strings.Contains(evs[0].Body, "1 of 1 succeeded") {
		t.Fatalf("published run: %+v", evs)
	}
}

// A playbook sent a package's command to endpoints the package does not fit.
func TestPlaybookPackageRequirements(t *testing.T) {
	f := newLeftOut(t)
	ctx := context.Background()
	id := f.commandPackage()
	target := store.AgentRecord{AgentID: f.ids[0], Hostname: "h", OS: "linux", Arch: "arm64"}
	target.MemTotalMB = 2048
	if err := f.st.UpsertSensorData(ctx, f.ids[0], string(proto.SensorDisks), time.Now(), []byte(`[{"mountpoint":"/","free_gb":3}]`)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		need store.SoftwareRequirements
		op   string
		want string
	}{
		{store.SoftwareRequirements{Arch: []string{"amd64"}}, "install", "needs amd64"},
		{store.SoftwareRequirements{MinRAMMB: 4096}, "install", "needs 4096 MB RAM"},
		{store.SoftwareRequirements{MinDiskGB: 10}, "install", "needs 10 GB free"},
		{store.SoftwareRequirements{MinDiskGB: 10}, "remove", "has no remove command"},
	} {
		pkg, err := f.st.GetSoftwarePackage(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		pkg.Requirements = c.need
		if _, err := f.st.UpsertSoftwarePackage(ctx, *pkg); err != nil {
			t.Fatal(err)
		}
		status, detail := f.s.runPlaybookStep(ctx, idgen.New("run-"), playbookStep{Kind: "package", PackageID: id, Operation: c.op}, target, "test")
		if status != "skipped" || !strings.Contains(detail, c.want) {
			t.Errorf("%+v %s: %s %q", c.need, c.op, status, detail)
		}
	}
}

// A role that names no groups reaches the whole fleet, so a script that only
// renamed one lifted its limits.
func TestRoleKeepsItsLimits(t *testing.T) {
	f := newLeftOut(t)
	ctx := context.Background()
	role, err := f.st.CreateRole(ctx, idgen.New("role-"), idgen.New("left out "), "", []string{"groups.manage"}, []string{f.group})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.exec(`DELETE FROM roles WHERE id = $1`, role.ID) })
	name := idgen.New("renamed ")
	f.save("PUT /api/admin/roles/{id}", role.ID, `{"name":"`+name+`"}`)
	now, err := f.st.GetRole(ctx, role.ID)
	if err != nil {
		t.Fatal(err)
	}
	if now.Name != name || !slices.Equal(now.ComputerGroupIDs, []string{f.group}) || !slices.Equal(now.Permissions, role.Permissions) {
		t.Fatalf("a rename left %+v", now)
	}
	f.save("PUT /api/admin/roles/{id}", role.ID, `{"name":"`+name+`","computer_group_ids":[]}`)
	if now, err = f.st.GetRole(ctx, role.ID); err != nil || len(now.ComputerGroupIDs) != 0 {
		t.Fatalf("an empty list chooses the whole fleet: %+v, %v", now, err)
	}
}
