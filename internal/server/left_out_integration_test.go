package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/vault"
	"github.com/mustra-dev/mustra/internal/store"
)

// leftOutFixture is a server whose routes, permission checks and gate are the
// real ones.
type leftOutFixture struct {
	t    *testing.T
	ctx  context.Context
	st   *store.Store
	s    *Server
	root *store.User
	tag  string

	agent, group string
}

func newLeftOutFixture(t *testing.T) *leftOutFixture {
	t.Helper()
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	key, _ := vault.GenerateKey()
	v, err := vault.New(st, key)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{logger: slog.Default(), store: st, live: &liveConfig{staleAfter: time.Hour}, syslog: &syslogSink{}, vault: v, telemetry: newTelemetryHub()}
	s.auth = auth.New(ctx, st, nil, false, slog.Default())
	s.routes()
	f := &leftOutFixture{t: t, ctx: ctx, st: st, s: s, tag: idgen.New("")[:8],
		root: &store.User{ID: "usr-root", Username: "root", Active: true, IsAdmin: true}}
	f.agent = f.newAgent()
	f.group = f.newGroup(f.agent)
	return f
}

func (f *leftOutFixture) newAgent() string {
	id := idgen.New("agt-")
	if err := f.st.RecordFacts(f.ctx, proto.Facts{AgentID: id, Timestamp: time.Now().UTC(), Hostname: id, OS: "linux"}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteAgent(context.Background(), id) })
	return id
}

func (f *leftOutFixture) newGroup(members ...string) string {
	id := idgen.New("cgrp-")
	if _, err := f.st.UpsertComputerGroup(f.ctx, store.ComputerGroup{ID: id, Name: id, Kind: "static", MatchMode: "all", MemberIDs: members}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _, _, _ = f.st.DeleteComputerGroupAndOrphans(context.Background(), id) })
	return id
}

// limited is an account whose management rights are one group.
func (f *leftOutFixture) limited(group string, perms ...string) *store.User {
	role, err := f.st.CreateRole(f.ctx, idgen.New("role-"), idgen.New("limited "), "", append(perms, auth.PermFleetRead), []string{group})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteRole(context.Background(), role.ID) })
	u, err := f.st.CreateLocalUser(f.ctx, idgen.New("usr-"), idgen.New("limited-"), "", "limited")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteUser(context.Background(), u.ID) })
	if err := f.st.AssignUserRole(f.ctx, u.ID, role.ID); err != nil {
		f.t.Fatal(err)
	}
	return u
}

func (f *leftOutFixture) call(u *store.User, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.s.routeLog.ServeHTTP(rec, asUser(httptest.NewRequest(method, path, strings.NewReader(body)), u))
	return rec
}

// create posts a body and answers the new record's ID.
func (f *leftOutFixture) create(path, body string) string {
	f.t.Helper()
	rec := f.call(f.root, "POST", path, body)
	if rec.Code >= 300 {
		f.t.Fatalf("POST %s: %d %s", path, rec.Code, rec.Body)
	}
	id := idIn(rec.Body.Bytes())
	if id == "" {
		f.t.Fatalf("POST %s: no ID in %s", path, rec.Body)
	}
	f.t.Cleanup(func() { f.call(f.root, "DELETE", path+"/"+id, "") })
	return id
}

// idIn finds "id" in an answer, at the top or one level down.
func idIn(raw []byte) string {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	var id string
	if json.Unmarshal(m["id"], &id); id != "" {
		return id
	}
	for _, v := range m {
		if id = idIn(v); id != "" {
			return id
		}
	}
	return ""
}

// kept is a record as the route's update sees it, without what the server
// writes by itself.
func (f *leftOutFixture) kept(route, id string) map[string]any {
	f.t.Helper()
	r := httptest.NewRequest("PUT", "/", nil).WithContext(f.ctx)
	r.SetPathValue("id", id)
	now, err := leftOutRoutes()[route].stored(f.s, r, id)
	if err != nil || now == nil {
		f.t.Fatalf("%s: no record %q: %v", route, id, err)
	}
	raw, _ := json.Marshal(now)
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		f.t.Fatal(err)
	}
	for _, name := range []string{"updated_at", "updated_by", "created_by", "last_error", "last_state", "last_detail", "last_evaluated",
		"last_polled_at", "next_run_at", "last_ok_at"} {
		delete(out, name)
	}
	return out
}

// An update through the API changes what its body names. What the body leaves
// out used to be cleared: a playbook lost its schedule, a patch schedule its
// targets, which made it one for the whole fleet.
func TestUpdatesKeepWhatTheBodyLeavesOut(t *testing.T) {
	f := newLeftOutFixture(t)
	n := func(kind string) string { return kind + " " + f.tag }
	t.Setenv("MUSTRA_WEBHOOK_ALLOWED_HOSTS", "127.0.0.1")

	pkg := f.create("/api/software", `{"name":"`+n("pkg")+`","vendor":"Acme","version":"1.2","description":"d","category":"c","icon":"box",
		"commands":{"linux":{"install":"true $(size)","remove":"false"}},"detect":{"app_name":"acme","match":"contains"},"requirements":{"arch":["amd64"],"min_ram_mb":512},
		"group_ids":["`+f.group+`"],"self_service":true,"allow_requests":true,"require_explicit_targets":true,"enabled":false,
		"command_timeout_seconds":90,"expire_seconds":600,"parameters":[{"name":"size","type":"text","default":"s"}]}`)
	plan := f.create("/api/deployment-plans", `{"name":"`+n("plan")+`","kind":"custom","rings":[{"name":"first","group_id":"`+f.group+`","success_rate":90}]}`)
	playbookBody := `"description":"d","os":"linux","group_id":"` + f.group + `","steps":[{"name":"one","kind":"package","package_id":"` + pkg + `","operation":"install"}]`
	playbook := f.create("/api/playbooks", `{"name":"`+n("playbook")+`",`+playbookBody+`,"enabled":false,"schedule_kind":"weekly","time_of_day":"04:30","weekday":3,"wake_minutes":7}`)
	quiet := f.create("/api/playbooks", `{"name":"`+n("quiet")+`",`+playbookBody+`}`)
	dashboard := f.create("/api/dashboards", `{"name":"`+n("dashboard")+`","panels":[{"id":"p1","title":"t","source":"endpoints","chart":"number"}]}`)
	revealBody := `"description":"d","enabled":true,"group_ids":["` + f.group + `"],"roots":{"linux":["/srv"]},"exclude":["*.bak"],"extensions":[".txt"],
		"max_size_bytes":4096,"modified_within_days":9,"custom_patterns":[{"id":"x","name":"x","regex":"abc[0-9]+"}],"min_matches":2,"interval_hours":48,"snippets":true`
	revealRule := f.create("/api/reveal/rules", `{"name":"`+n("reveal")+`",`+revealBody+`}`)
	connection := idgen.New("acc-")
	if err := f.st.SaveAppCredConnection(f.ctx, store.AppCredConnection{ID: connection, Kind: "authentik", Name: "sso", Config: map[string]string{"url": "https://127.0.0.1:1"}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteAppCredConnection(context.Background(), connection) })
	indicator := f.create("/api/hunt/iocs", `{"name":"`+n("indicator")+`","kind":"process_name","value":"p`+f.tag+`","severity":"critical","description":"d","source":"s"}`)
	watchlist := f.create("/api/watchlists", `{"name":"`+n("watchlist")+`","description":"d","template":"t","paths":["/srv/lo"],"registry_keys":["HKLM\\Lo"],"follow_symlinks":true}`)
	f.scriptChecker()
	at := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)

	cases := []struct {
		route string
		// add creates the record; without it the route saves a setting,
		// which put writes first.
		add func() string
		put string
		// renames is the update: one field that is not in the rest.
		field, value string
	}{
		{route: "PUT /api/playbooks/{id}", add: func() string { return playbook }},
		{route: "PUT /api/software/{id}", add: func() string { return pkg }},
		{route: "PUT /api/deploy/packages/{id}", add: func() string { return pkg }, field: "name", value: n("pkg again")},
		{route: "PUT /api/deployment-plans/{id}", add: func() string { return plan }},
		{route: "PUT /api/playbook-triggers/{id}", field: "title_match", value: "printer", add: func() string {
			return f.create("/api/playbook-triggers", `{"playbook_id":"`+quiet+`","kind":"event","enabled":true,"source":"integrity","severity":"critical","title_match":"disk","min_interval_seconds":7200}`)
		}},
		{route: "PUT /api/enforce/policies/{id}", add: func() string {
			return f.create("/api/enforce/policies", `{"name":"`+n("enforce")+`","description":"d","os":"linux","group_id":"`+f.group+`","mode":"enforce","enabled":false,
				"settings":[{"id":"a","name":"a","rules":["f:/etc/hosts exists"],"remediate_linux":"true"}]}`)
		}},
		{route: "PUT /api/schedules/{id}", add: func() string {
			return f.create("/api/schedules", `{"name":"`+n("schedule")+`","package_id":"`+pkg+`","operation":"remove","parameters":{"size":"xl"},"group_ids":["`+f.group+`"],
				"allow_reboot":true,"force_remove":true,"expire_seconds":700,"override_windows":true,"plan_id":"`+plan+`","notify_on_finish":true,"wake_minutes":5,
				"kind":"weekly","time_of_day":"05:15","weekday":2,"enabled":true}`)
		}},
		{route: "PUT /api/patches/schedules/{id}", add: func() string {
			return f.create("/api/patches/schedules", `{"name":"`+n("patches")+`","target_os":"linux","target_site":"attic","plan_id":"`+plan+`","wake_minutes":6,"kind":"weekly",
				"time_of_day":"06:10","weekday":4,"override_windows":true,"restart_mode":"if_required","restart_warn_minutes":15}`)
		}},
		{route: "PUT /api/patches/probes/{id}", add: func() string {
			return f.create("/api/patches/probes", `{"name":"`+n("probe")+`","kind":"http","target":"http://10.1.2.3/","expect_status":204,"expect_text":"ok","allow_remote":true,"enabled":false,"group_ids":["`+f.group+`"],"agent_ids":["`+f.agent+`"]}`)
		}},
		{route: "PUT /api/patch-policies/{id}", add: func() string {
			return f.create("/api/patch-policies", `{"name":"`+n("list")+`","kind":"allow","description":"d","enabled":true,"group_ids":["`+f.group+`"],"rules":{"os":["linux"],"min_age_days":7}}`)
		}},
		{route: "PUT /api/dashboard-alerts/{id}", add: func() string {
			return f.create("/api/dashboard-alerts", `{"name":"`+n("alert")+`","dashboard_id":"`+dashboard+`","panel_id":"p1","condition":{"op":"gt","value":3},"severity":"critical","enabled":true}`)
		}},
		{route: "PUT /api/admin/integrations/{id}", add: func() string {
			id := idgen.New("int-")
			if err := f.st.SaveIntegration(f.ctx, store.Integration{ID: id, Kind: "webhook", Name: n("hook"), Enabled: true, Events: []string{"alert", "audit"},
				MinSeverity: "critical", Config: map[string]string{"url": "https://127.0.0.1:1/x"}}, nil); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.st.DeleteIntegration(context.Background(), id) })
			return id
		}},
		{route: "PUT /api/certificates/managed/{id}", add: func() string {
			return f.create("/api/certificates/managed", `{"agent_id":"`+f.agent+`","name":"`+n("cert")+`","names":["a.example"],"cert_path":"/etc/a.pem","key_path":"/etc/a.key",
				"reload_cmd":"true","verify_port":8443,"ca":"private","renew_days":20,"approval":"approve","enabled":true}`)
		}},
		{route: "PUT /api/certificates/apps/connections/{id}", add: func() string { return connection }},
		{route: "PUT /api/certificates/apps/credentials/{id}", field: "display_name", value: "other", add: func() string {
			return f.create("/api/certificates/apps/credentials", `{"app_name":"`+n("app")+`","cred_type":"certificate","display_name":"x","expires_at":"`+at+`","rotate_days":30,"renew_days":12,"mode":"remind","grace_days":4}`)
		}},
		{route: "PUT /api/asset-attributes/{id}", field: "label", value: "Floor", add: func() string {
			return f.create("/api/asset-attributes", `{"name":"lo_`+strings.ToLower(strings.ReplaceAll(f.tag, "-", "_"))+`","label":"Room","kind":"select","options":["a","b"],"description":"d"}`)
		}},
		{route: "PUT /api/content-sets/{id}", add: func() string {
			return f.create("/api/content-sets", `{"name":"`+n("set")+`","description":"d","contents":{"packages":["`+pkg+`"]}}`)
		}},
		{route: "PUT /api/approval-policies/{id}", add: func() string {
			return f.create("/api/approval-policies", `{"name":"`+n("approval")+`","module":"deploy","group_ids":["`+f.group+`"],"min_devices":5,"enabled":true}`)
		}},
		{route: "PUT /api/reveal/rule-sets/{id}", add: func() string {
			return f.create("/api/reveal/rule-sets", `{"name":"`+n("rule set")+`","regime":"gdpr","description":"d","rule_ids":["`+revealRule+`"],"group_ids":["`+f.group+`"],"enabled":true}`)
		}},
		{route: "PUT /api/maintenance-windows/{id}", add: func() string {
			return f.create("/api/maintenance-windows", `{"name":"`+n("window")+`","description":"d","enabled":true,"group_ids":["`+f.group+`"],"weekdays":[1,2],"start_time":"22:00",
				"duration_minutes":90,"timezone":"Europe/Berlin","applies_to":["patch"],"platform":"linux","recurrence":"weekly","interval":2,"start_date":"2026-01-05","time_base":"endpoint","observe_dst":false}`)
		}},
		{route: "PUT /api/deploy/templates/{id}", add: func() string {
			return f.create("/api/deploy/templates", `{"name":"`+n("template")+`","description":"d","package_id":"`+pkg+`","operation":"remove","plan_id":"`+plan+`","parameters":{"size":"m"},
				"allow_reboot":true,"force_remove":true,"expire_seconds":60,"override_windows":true}`)
		}},
		{route: "PUT /api/tracked-products/{id}", add: func() string {
			return f.create("/api/tracked-products", `{"name":"`+n("product")+`","vendor":"Acme","executables":["acme.exe"],"cost_per_seat_cents":900,"currency":"EUR","package_id":"`+pkg+`","notes":"n"}`)
		}},
		{route: "PUT /api/clients/profiles/{id}", add: func() string {
			return f.create("/api/clients/profiles", `{"name":"`+n("profile")+`","description":"d","priority":4,"group_ids":["`+f.group+`"],"settings":{"log_level":"debug","random_delay_seconds":9},"upgrade_ring":2,"enabled":false}`)
		}},
		{route: "PUT /api/hunt/signals/{id}", add: func() string {
			return f.create("/api/hunt/signals", `{"name":"`+n("signal")+`","description":"d","severity":"critical","expression":"process.name is 'left-out'","enabled":false}`)
		}},
		{route: "PUT /api/hunt/rules/{id}", field: "description", value: "other", add: func() string {
			r, _, err := f.st.SaveDetectionRule(f.ctx, store.DetectionRule{ID: idgen.New("rule-"), Kind: store.RuleKindYARA, Name: "lo_" + strings.ReplaceAll(f.tag, "-", "_"),
				Source: "rule lo_" + strings.ReplaceAll(f.tag, "-", "_") + " { condition: true }", Severity: "critical", Tags: []string{"a"}, Description: "d", Enabled: true, ScanOnChange: true})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = f.st.DeleteDetectionRule(context.Background(), r.ID) })
			return r.ID
		}},
		{route: "PUT /api/hunt/rule-schedules/{id}", add: func() string {
			return f.create("/api/hunt/rule-schedules", `{"name":"`+n("scan")+`","paths":["/srv"],"exclude":["/srv/x"],"max_file_bytes":1000,"time_budget_seconds":60,"group_ids":["`+f.group+`"],
				"kind":"weekly","time_of_day":"07:20","weekday":5,"enabled":true}`)
		}},
		{route: "PUT /api/connect/exports/{id}", add: func() string {
			return f.create("/api/connect/exports", `{"name":"`+n("export")+`","source":"endpoints","format":"csv","destination":"webhook","target":"https://127.0.0.1:1/x","webhook_style":"slack","interval_minutes":60,"enabled":false}`)
		}},
		{route: "PUT /api/threats/{id}", field: "title", value: n("threat again"), add: func() string {
			return f.create("/api/threats", `{"title":"`+n("threat")+`","cves":["CVE-2026-1234"],"summary":"s","mitigation":"m","refs":[{"label":"l","url":"https://example.com/"}],
				"rule":{"label":"r","apps":["acme"],"os":["linux"]},"questions":["Get Computer Name from all machines"],"archived":true}`)
		}},
		{route: "PUT /api/backup-sources/{id}", add: func() string {
			b, err := f.st.SaveBackupSource(f.ctx, store.BackupSource{ID: idgen.New("bks-"), Kind: "pbs", Name: n("pbs"), URL: "https://127.0.0.1:1", TokenID: "a@pbs!b",
				Secret: "sealed", Fingerprint: strings.Repeat("ab", 32), Datastore: "main"})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.call(f.root, "DELETE", "/api/backup-sources/"+b.ID, "") })
			return b.ID
		}},
		{route: "PUT /api/discover/surveys/{id}", add: func() string {
			// Its community is sealed: an update that lost it would be refused.
			return f.create("/api/discover/surveys", `{"name":"`+n("survey")+`","enabled":true,"agent_ids":["`+f.agent+`"],"subnets":["10.9.0.0/24"],"allow_off_link":true,
				"protocols":["ipp","snmp"],"interval_hours":12,"packets_per_second":33,"concurrency":3,"timeout_ms":900,"budget_seconds":300,"snmp":{"version":"2c","community":"lab"}}`)
		}},
		{route: "PUT /api/mdm/update-policies/{id}", add: func() string {
			p, err := f.st.SaveMDMUpdatePolicy(f.ctx, store.MDMUpdatePolicy{ID: idgen.New("mdmp-"), Name: n("macs"), GroupIDs: []string{f.group}, MajorUpgrades: true, Days: 9,
				TimeOfDay: "18:00", Weekdays: []int{2}, DetailsURL: "https://example.com/"}, false)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.call(f.root, "DELETE", "/api/mdm/update-policies/"+p.ID, "") })
			return p.ID
		}},
		{route: "PUT /api/provisioning/images/{id}", add: func() string {
			im, err := f.st.SaveProvisioningImage(f.ctx, store.ProvisioningImage{ID: idgen.New("pim-"), Name: n("image"), Family: "ubuntu", KernelArgs: "quiet",
				InstallSource: "http://10.0.0.1/iso", Defaults: map[string]string{"timezone": "UTC"}, Assets: map[string]store.ProvisioningAsset{
					"kernel": {FileID: "f-1", Name: "vmlinuz", SizeBytes: 3}, "initrd": {URL: "http://10.0.0.1/initrd"}}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.call(f.root, "DELETE", "/api/provisioning/images/"+im.ID, "") })
			return im.ID
		}},
		{route: "PUT /api/provisioning/machines/{id}", add: func() string {
			return f.create("/api/provisioning/machines", `{"mac":"52:54:00:`+f.tag[:2]+`:01:02","name":"`+n("machine")+`","variables":{"hostname":"left-out"}}`)
		}},
		{route: "PUT /api/selfservice/categories/{id}", field: "name", value: "Lo " + f.tag, add: func() string {
			return f.create("/api/selfservice/categories", `{"name":"Left `+f.tag+`","icon":"globe"}`)
		}},
		{route: "PUT /api/admin/roles/{id}", add: func() string {
			return f.create("/api/admin/roles", `{"name":"`+n("role")+`","description":"d","permissions":["fleet.read"],"computer_group_ids":["`+f.group+`"]}`)
		}},
		{route: "PUT /api/admin/oidc-providers/{id}", field: "label", value: "Other", add: func() string {
			id := "lo" + strings.ToLower(f.tag)
			if _, err := f.st.UpsertOIDCProvider(f.ctx, store.OIDCProviderRow{ID: id, Label: "SSO", Kind: "authentik", IssuerURL: "http://127.0.0.1:1", ClientID: "c",
				RedirectURL: "https://console.example/cb", Enabled: false, SortOrder: 3}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { f.call(f.root, "DELETE", "/api/admin/oidc-providers/"+id, "") })
			return id
		}},
		{route: "PUT /api/ai/connections/{id}", add: func() string {
			id := idgen.New("aic-")
			if err := f.st.UpsertAIConnection(f.ctx, store.AIConnection{ID: id, Name: n("ai"), Provider: aiBedrock, Region: "eu-west-1", Model: "m", ServerIdentity: true, MaxTokens: 900}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _, _ = f.st.DeleteAIConnection(context.Background(), id) })
			return id
		}},
		{route: "PUT /api/hunt/iocs/{id}", add: func() string { return indicator }},
		{route: "PUT /api/watchlists/{id}", add: func() string { return watchlist }},
		{route: "PUT /api/integrity/monitors/{id}", add: func() string {
			return f.create("/api/integrity/monitors", `{"name":"`+n("monitor")+`","watchlist_id":"`+watchlist+`","group_ids":["`+f.group+`"],"enabled":false}`)
		}},
		{route: "PUT /api/integrity/labels/{id}", add: func() string {
			return f.create("/api/integrity/labels", `{"name":"`+n("label")+`","expected":true,"priority":7,"criteria":{"path_prefix":"/srv/lo"},"enabled":false}`)
		}},
		{route: "PUT /api/sensors/custom/{id}", add: func() string { return f.customSensor(n("sensor")) }},
		{route: "PUT /api/evidence/settings", field: "quota_gb", value: "61", put: `{"retention_days":45,"quota_gb":60,"max_item_mb":700}`},
		{route: "PUT /api/telemetry", field: "scrape", value: `{"enabled":true}`,
			put: `{"metrics":{"enabled":true,"interval_seconds":45,"group_ids":["` + f.group + `"]},"remote_write":{"url":"http://127.0.0.1:1/w","username":"u","clear_secret":true},"scrape":{"enabled":false},"labels":{"job":"j","extra":{"a":"b"}}}`},
		{route: "PUT /api/deploy/settings", field: "cache_mb", value: "77",
			put: `{"cache_mb":55,"endpoint_logs":{"retention_days":9,"archive_mb":90,"rotate_mb":9,"compress_files":3},"server_logs":{"retention_days":8,"archive_mb":80,"rotate_mb":8,"compress_files":2}}`},
		{route: "PUT /api/backups/settings", field: "hour_utc", value: "5", put: `{"enabled":true,"hour_utc":4,"keep":21,"include_package_files":true,"include_evidence":true}`},
		{route: "PUT /api/provisioning/settings", field: "arm_hours", value: "7",
			put: `{"enabled":true,"boot_url":"http://10.0.0.5:8069","allowed_networks":["10.0.0.0/8"],"answer_ttl_minutes":11,"arm_hours":6,"enroll_ttl_hours":9,"site":"attic"}`},
		{route: "PUT /api/selfservice/branding", field: "welcome", value: "Hi", put: `{"org_name":"Acme","welcome":"Hello","help_text":"Ask","theme":"light"}`},
		{route: "PUT /api/admin/email-shared", field: "macros", value: `{{define "a"}}y{{end}}`, put: `{"vars":{"desk":"x"},"macros":"{{define \"a\"}}x{{end}}"}`},
	}
	tested := map[string]bool{
		// Through the PUT of the same table entry.
		"POST /api/playbooks": true, "POST /api/enforce/policies": true, "POST /api/schedules": true, "POST /api/software": true,
		"POST /api/hunt/iocs": true, "POST /api/sensors/custom": true,
	}
	for _, c := range cases {
		tested[c.route] = true
		t.Run(c.route, func(t *testing.T) {
			f.t = t
			field, value := c.field, c.value
			if field == "" {
				field, value = "name", "renamed "+f.tag
			}
			path := strings.TrimPrefix(c.route, "PUT ")
			id := ""
			if c.add != nil {
				id = c.add()
				path = strings.Replace(path, "{id}", id, 1)
			} else {
				t.Cleanup(func() { f.resetSettings() })
				if rec := f.call(f.root, "PUT", path, c.put); rec.Code >= 300 {
					t.Fatalf("first save: %d %s", rec.Code, rec.Body)
				}
			}
			var want any
			if json.Unmarshal([]byte(value), &want) != nil {
				want = value
			}
			body, _ := json.Marshal(map[string]any{field: want})
			before := f.kept(c.route, id)
			if rec := f.call(f.root, "PUT", path, string(body)); rec.Code >= 300 {
				t.Fatalf("%s: %d %s", body, rec.Code, rec.Body)
			}
			after := f.kept(c.route, id)
			if !reflect.DeepEqual(after[field], want) {
				t.Errorf("%s was not saved: %v", field, after[field])
			}
			before[field], after[field] = nil, nil
			for name := range before {
				if !reflect.DeepEqual(before[name], after[name]) {
					t.Errorf("%s left out: was %v, now %v", name, before[name], after[name])
				}
			}
		})
	}
	f.t = t
	t.Run("POST /api/reveal/rules", func(t *testing.T) {
		tested["POST /api/reveal/rules"] = true
		before := f.kept("POST /api/reveal/rules", revealRule)
		if rec := f.call(f.root, "POST", "/api/reveal/rules", `{"id":"`+revealRule+`","name":"other"}`); rec.Code != http.StatusOK {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		after := f.kept("POST /api/reveal/rules", revealRule)
		before["name"] = "other"
		if !reflect.DeepEqual(before, after) {
			t.Errorf("was %v\nnow %v", before, after)
		}
	})
	for route := range leftOutRoutes() {
		if !tested[route] {
			t.Errorf("%s is not tested", route)
		}
	}
}

func (f *leftOutFixture) resetSettings() {
	for _, key := range []string{settingTelemetry, deploySettingsKey, settingBackupScheduleEnabled, settingBackupHourUTC, settingBackupKeep, settingBackupIncludePackages,
		settingBackupIncludeEvidence, settingProvisioning, settingSelfServiceBranding, settingEmailShared,
		evidenceSettingRetention, evidenceSettingQuota, evidenceSettingMaxItem} {
		_ = f.st.SetSetting(context.Background(), key, "", "test-cleanup")
	}
}

// save puts a body on a record and fails unless the answer is as wanted.
func (f *leftOutFixture) save(u *store.User, path, body string, want int) string {
	f.t.Helper()
	rec := f.call(u, "PUT", path, body)
	if rec.Code != want {
		f.t.Fatalf("PUT %s %s: %d %s, want %d", path, body, rec.Code, rec.Body, want)
	}
	return rec.Body.String()
}

// Naming a field with an empty value, or null, still clears it.
func TestAnUpdateClearsWhatItNamesEmpty(t *testing.T) {
	f := newLeftOutFixture(t)
	id := f.create("/api/playbooks", `{"name":"clear `+f.tag+`","description":"d","os":"linux","group_id":"`+f.group+`",
		"steps":[{"name":"one","kind":"package","package_id":"`+f.pkg()+`","operation":"install"}],"schedule_kind":"weekly","time_of_day":"04:30","weekday":3}`)
	f.save(f.root, "/api/playbooks/"+id, `{"description":"","schedule_kind":null}`, 200)
	p, err := f.st.GetPlaybook(f.ctx, id)
	if err != nil || p.Description != "" || p.ScheduleKind != "" || p.StepCount != 1 || p.GroupID != f.group {
		t.Fatalf("after clearing: %+v %v", p, err)
	}

	sched := f.create("/api/patches/schedules", `{"name":"clear `+f.tag+`","kind":"daily","time_of_day":"02:00","target_os":"linux","target_site":"lab"}`)
	// The target is one thing: a site alone does not stay linux only.
	f.save(f.root, "/api/patches/schedules/"+sched, `{"target_site":"branch"}`, 200)
	now, err := f.st.GetPatchSchedule(f.ctx, sched)
	if err != nil || now.TargetSite != "branch" || now.TargetOS != "" || now.TimeOfDay != "02:00" {
		t.Fatalf("after a new target: %+v %v", now, err)
	}
}

// What is filled in is not trusted more than what is sent: a body that is no
// single clear object is refused, and nothing is saved.
func TestAnUpdateRefusesAnAmbiguousBody(t *testing.T) {
	f := newLeftOutFixture(t)
	id := f.create("/api/maintenance-windows", `{"name":"amb `+f.tag+`","kind":"daily","start_time":"01:00","duration_minutes":60,"group_ids":["`+f.group+`"]}`)
	path := "/api/maintenance-windows/" + id
	before := f.kept("PUT /api/maintenance-windows/{id}", id)
	for _, body := range []string{``, `null`, `[]`, `"x"`, `{"name":`, `{"name":"a","name":"b"}`, `{"name":"a","Name":"b"}`, `{"name":"a"} {"name":"b"}`} {
		if rec := f.call(f.root, "PUT", path, body); rec.Code != http.StatusBadRequest {
			t.Errorf("%q: %d %s", body, rec.Code, rec.Body)
		}
	}
	if rec := f.call(f.root, "PUT", path, `{"name":"`+strings.Repeat("a", maxGatedBody)+`"}`); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a body over the limit: %d", rec.Code)
	}
	if now := f.kept("PUT /api/maintenance-windows/{id}", id); !reflect.DeepEqual(before, now) {
		t.Errorf("a refused body was saved: %v, was %v", now, before)
	}
	if rec := f.call(f.root, "PUT", "/api/maintenance-windows/none", `{"name":"a"}`); rec.Code < 400 {
		t.Errorf("a window that does not exist: %d %s", rec.Code, rec.Body)
	}
}

// The gate checks the body the handler saves. Moving a record that keeps its
// schedule is scheduling it on the new endpoints.
func TestAnUpdateIsCheckedWithWhatItKeeps(t *testing.T) {
	f := newLeftOutFixture(t)
	theirs := f.newGroup(f.newAgent())
	limited := f.limited(f.group, auth.PermPatchesManage, auth.PermDeployManage)
	sched := f.create("/api/patches/schedules", `{"name":"gate `+f.tag+`","kind":"daily","time_of_day":"02:00","target_agents":["`+f.agent+`"]}`)
	f.save(limited, "/api/patches/schedules/"+sched, `{"name":"gate 2 `+f.tag+`"}`, 200)
	now, err := f.st.GetPatchSchedule(f.ctx, sched)
	if err != nil || len(now.TargetAgents) != 1 || now.TargetAgents[0] != f.agent {
		t.Fatalf("a rename changed the targets: %+v %v", now, err)
	}

	id := f.create("/api/playbooks", `{"name":"gate `+f.tag+`","os":"linux","group_id":"`+f.group+`","schedule_kind":"daily","time_of_day":"02:00",
		"steps":[{"name":"one","kind":"package","package_id":"`+f.pkg()+`","operation":"install"}]}`)
	f.save(limited, "/api/playbooks/"+id, `{"description":"mine"}`, 200)
	f.save(limited, "/api/playbooks/"+id, `{"group_id":"`+theirs+`"}`, 403)
	f.save(f.root, "/api/playbooks/"+id, `{"group_id":"`+theirs+`"}`, 200)
	// Now it runs on endpoints the limited account does not manage.
	f.save(limited, "/api/playbooks/"+id, `{"description":"still mine"}`, 403)
}

// The settings with parts keep the parts of a part.
func TestSettingsKeepTheOtherFieldsOfASection(t *testing.T) {
	spec := leftOutFields{sections: true}
	var given, stored jsonObject
	_ = json.Unmarshal([]byte(`{"a":{"x":1,"z":null},"n":null}`), &given)
	_ = json.Unmarshal([]byte(`{"a":{"x":0,"y":2,"z":3},"b":{"q":1},"n":{"w":1}}`), &stored)
	got, _ := json.Marshal(spec.fill(given, stored))
	if want := `{"a":{"x":1,"y":2,"z":null},"b":{"q":1},"n":null}`; string(got) != want {
		t.Fatalf("filled %s, want %s", got, want)
	}
}

// A package can be renamed after a group it is offered to was deleted.
func TestPackageDetailsKeepADeletedGroup(t *testing.T) {
	f := newLeftOutFixture(t)
	gone := idgen.New("cgrp-")
	id := f.create("/api/software", `{"name":"gone `+f.tag+`","commands":{"linux":{"install":"true"}},"detect":{"app_name":"a"},"group_ids":["`+f.group+`"]}`)
	pkg, err := f.st.GetSoftwarePackage(f.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	pkg.GroupIDs = []string{gone}
	if _, err := f.st.UpsertSoftwarePackage(f.ctx, *pkg); err != nil {
		t.Fatal(err)
	}
	f.save(f.root, "/api/deploy/packages/"+id, `{"name":"renamed `+f.tag+`"}`, 200)
	f.save(f.root, "/api/deploy/packages/"+id, `{"group_ids":["`+idgen.New("cgrp-")+`"]}`, 400)
}

// FuzzFillLeftOut: whatever the body, a field it names keeps its value and
// one it does not name gets the stored one.
func FuzzFillLeftOut(f *testing.F) {
	for _, seed := range []string{`{}`, `{"name":""}`, `{"NAME":null,"list":[]}`, `{"part":{"a":1}}`, `{"part":3}`, `[1]`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, body string) {
		if checkGatedBody([]byte(body)) != nil {
			return
		}
		var given jsonObject
		if json.Unmarshal([]byte(body), &given) != nil || given == nil {
			return
		}
		was := map[string]string{}
		for name, v := range given {
			was[name] = string(v)
		}
		stored := jsonObject{"name": json.RawMessage(`"n"`), "list": json.RawMessage(`["a"]`), "part": json.RawMessage(`{"a":0,"b":2}`)}
		got := leftOutFields{}.fill(given, stored)
		for name, v := range was {
			if string(got[name]) != v {
				t.Fatalf("%q: %s became %s", name, v, got[name])
			}
		}
		if len(got) > len(was)+len(stored) {
			t.Fatalf("fields nobody named: %v", got)
		}
		if _, err := json.Marshal(got); err != nil {
			t.Fatal(err)
		}
	})
}

// pkg is a package for a playbook to install.
func (f *leftOutFixture) pkg() string {
	f.t.Helper()
	return f.create("/api/software", `{"name":"pkg `+idgen.New("")+`","commands":{"linux":{"install":"true"}},"detect":{"app_name":"a"}}`)
}
