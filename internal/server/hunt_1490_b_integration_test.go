package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// The catalog clears the Self Service version of a package when that version
// was retired, and "" is documented as the current one. It was never stored.
func TestSelfServiceVersionPinCanBeCleared(t *testing.T) {
	f := newLeftOutFixture(t)
	id := f.create("/api/software", `{"name":"pin `+f.tag+`","commands":{"linux":{"install":"true"}},"detect":{"app_name":"a"}}`)
	rev, err := f.st.SaveDeployDraft(f.ctx, proto.DeployRevision{ID: idgen.New("rev-"), PackageID: id, Label: "1", CreatedBy: "root",
		Definition: proto.DeployDefinition{Version: 1, Variants: []proto.DeployVariant{{ID: "linux", OS: "linux", Actions: map[string]proto.DeployAction{"install": {}}}}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.PublishDeployRevision(f.ctx, *rev); err != nil {
		t.Fatal(err)
	}
	pin := func(body, want string) {
		t.Helper()
		f.save(f.root, "/api/deploy/packages/"+id, body, 200)
		if p, err := f.st.GetSoftwarePackage(f.ctx, id); err != nil || p.SelfServiceRevision != want {
			t.Fatalf("%s: pinned to %q, want %q (%v)", body, p.SelfServiceRevision, want, err)
		}
	}
	pin(`{"description":"d"}`, rev.ID)
	pin(`{"self_service_revision":""}`, "")
	pin(`{"self_service_revision":"`+rev.ID+`"}`, rev.ID)
	// Saving the package in the older form names no version either.
	f.save(f.root, "/api/software/"+id, `{"description":"again"}`, 200)
	if p, _ := f.st.GetSoftwarePackage(f.ctx, id); p.SelfServiceRevision != rev.ID {
		t.Fatalf("an update that says nothing about it unpinned it: %q", p.SelfServiceRevision)
	}
}

// audited are the audit entries under an action that name the record.
func (f *leftOutFixture) audited(action, id string) []store.AuditEvent {
	f.t.Helper()
	evs, err := f.st.ListAuditEvents(f.ctx, action, "", "", 500)
	if err != nil {
		f.t.Fatal(err)
	}
	return slices.DeleteFunc(evs, func(e store.AuditEvent) bool {
		return e.Action != action || !strings.Contains(e.Detail, id) && !strings.Contains(e.Target, id)
	})
}

// The guide promises every change in the audit log. A deletion is named after
// what was deleted, because its ID no longer says anything, and neither a
// secret nor a webhook's address is ever part of an entry.
func TestChangesAreInTheAuditLog(t *testing.T) {
	f := newLeftOutFixture(t)
	t.Setenv("MUSTRA_WEBHOOK_ALLOWED_HOSTS", "127.0.0.1")
	n := func(kind string) string { return kind + " " + f.tag }
	pkg := f.create("/api/software", `{"name":"`+n("app")+`","commands":{"linux":{"install":"true"}},"detect":{"app_name":"a"}}`)
	const hidden = "s3cret-value"

	for _, c := range []struct{ path, name, body, save, gone string }{
		{"/api/software", n("tool"), `"commands":{"linux":{"install":"true"}},"detect":{"app_name":"a"}`, "software.save", "software.delete"},
		{"/api/deploy/credentials", n("key"), `"username":"root","auth_type":"password","secret":"` + hidden + `"`, "deploy.credential_create", "deploy.credential_delete"},
		{"/api/deploy/templates", n("template"), `"package_id":"` + pkg + `","operation":"install"`, "deployment_template.save", "deployment_template.delete"},
		{"/api/deployment-plans", n("plan"), `"kind":"dynamic","rings":[{"name":"all","percent":100}]`, "deployment_plan.save", "deployment_plan.delete"},
		{"/api/clients/profiles", n("profile"), `"group_ids":["` + f.group + `"],"upgrade_ring":1`, "client_profile.save", "client_profile.delete"},
		{"/api/schedules", n("schedule"), `"package_id":"` + pkg + `","operation":"install","kind":"daily","time_of_day":"03:00","agent_ids":["` + f.agent + `"]`, "", "schedule.delete"},
		{"/api/eun", n("message"), `"kind":"info","title":"t","body":"b"`, "", "eun.delete"},
		{"/api/admin/integrations", n("hook"), `"kind":"webhook","enabled":false,"config":{"url":"https://127.0.0.1/` + hidden + `"},"secret":"` + hidden + `","events":["alert"],"min_severity":"warning"`, "", "settings.integration_delete"},
		{"/api/certificates/apps/connections", n("tenant"), `"kind":"authentik","config":{"base_url":"http://127.0.0.1:1"},"secret":"` + hidden + `"`, "", "appcreds.connection_delete"},
		{"/api/certificates/apps/credentials", n("credential"), `"app_name":"wiki","cred_type":"client_secret","display_name":"` + n("credential") + `","mode":"remind","renew_days":30,"expires_at":"2030-01-01T00:00:00Z"`, "", "appcreds.unmanage"},
	} {
		rec := f.call(f.root, "POST", c.path, `{"name":"`+c.name+`",`+c.body+`}`)
		if rec.Code >= 300 {
			t.Errorf("POST %s: %d %s", c.path, rec.Code, rec.Body)
			continue
		}
		id := idIn(rec.Body.Bytes())
		if c.path == "/api/admin/integrations" { // answers the whole list
			all, _ := f.st.ListIntegrations(f.ctx)
			id = all[slices.IndexFunc(all, func(i store.Integration) bool { return i.Name == c.name })].ID
		}
		if c.save != "" {
			if evs := f.audited(c.save, id); len(evs) != 1 || evs[0].Target != c.name || evs[0].Actor != "root" {
				t.Errorf("%s: %+v", c.save, evs)
			}
		}
		// The second finds nothing to delete, so it is no change.
		for range 2 {
			if rec := f.call(f.root, "DELETE", c.path+"/"+id, ""); rec.Code != 204 && rec.Code != 404 {
				t.Errorf("DELETE %s: %d %s", c.path, rec.Code, rec.Body)
			}
		}
		if evs := f.audited(c.gone, id); len(evs) != 1 || evs[0].Target != c.name || evs[0].Actor != "root" {
			t.Errorf("%s: %+v", c.gone, evs)
		}
	}

	policy := idgen.New("cp-")
	if err := f.st.UpsertCompliancePolicy(f.ctx, store.CompliancePolicy{ID: policy, Name: n("policy"), OS: "linux", Source: "test", Checks: []byte("[]")}); err != nil {
		t.Fatal(err)
	}
	f.call(f.root, "DELETE", "/api/compliance/policies/"+policy, "")
	if evs := f.audited("compliance.policy_delete", policy); len(evs) != 1 || evs[0].Target != n("policy") {
		t.Errorf("compliance.policy_delete: %+v", evs)
	}

	dash := f.create("/api/dashboards", `{"name":"`+n("dashboard")+`","panels":[{"id":"p1","title":"t","source":"endpoints","chart":"number"}]}`)
	copied := idIn(f.call(f.root, "POST", "/api/dashboards/"+dash+"/clone", "").Body.Bytes())
	t.Cleanup(func() { f.call(f.root, "DELETE", "/api/dashboards/"+copied, "") })
	if evs := f.audited("dashboard.save", copied); len(evs) != 1 {
		t.Errorf("a copied dashboard: %+v", evs)
	}
	f.call(f.root, "POST", "/api/deploy/packages/"+pkg+"/revisions", `{"label":"1.0","definition":{"version":1,"variants":[{"id":"linux","os":"linux","actions":{"install":{}}}]}}`)
	if evs := f.audited("deploy.draft_save", pkg); len(evs) != 1 {
		t.Errorf("a saved version: %+v", evs)
	}

	evs, err := f.st.ListAuditEvents(f.ctx, "", "", "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if strings.Contains(e.Detail+e.Target, hidden) {
			t.Errorf("a secret in the audit log: %s %s", e.Action, e.Detail)
		}
	}
}

// One endpoint patched from its page is in the audit log like a deployment to
// many. It used to leave a run and nothing else.
func TestPatchingOneEndpointIsInTheAuditLog(t *testing.T) {
	f := newLeftOutFixture(t)
	f.call(f.root, "POST", "/api/agents/"+f.agent+"/apply-patches", `{}`)
	evs := f.audited("patches.deploy", f.agent)
	if len(evs) != 1 || evs[0].AgentID != f.agent || evs[0].Actor != "root" {
		t.Fatalf("%+v", evs)
	}
}

// The guide to Apple MDM promises approval policies for it, and every MDM
// route parks and replays, but no policy could name the module.
func TestAnApprovalPolicyCanCoverAppleMDM(t *testing.T) {
	ts := newMDMTestServer(t)
	ctx := context.Background()
	ts.enrolled(t, mdmUDIDA)
	admin := ts.user(t, nil, auth.PermSettingsManage)
	op := ts.user(t, nil, auth.PermDeployManage, auth.PermFleetRead)
	save := func(module string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/approval-policies", strings.NewReader(`{"name":"`+idgen.New("mdm-")+`","module":"`+module+`"}`))
		w := httptest.NewRecorder()
		ts.s.handleSaveApprovalPolicy(w, r.WithContext(auth.WithUser(ctx, admin)))
		return w
	}
	rec := save("mdm")
	var pol store.ApprovalPolicy
	if err := json.Unmarshal(rec.Body.Bytes(), &pol); rec.Code != http.StatusOK || err != nil {
		t.Fatalf("a policy for mdm: %d %s", rec.Code, rec.Body)
	}
	t.Cleanup(func() { _ = ts.st.DeleteApprovalPolicy(context.Background(), pol.ID) })
	rec = ts.call(t, op, "POST /api/mdm/devices/{id}/commands", mdmUDIDA, `{"request_type":"ProfileList"}`)
	var parked struct {
		RequestID string `json:"request_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &parked)
	req, err := ts.st.GetApprovalRequest(ctx, parked.RequestID)
	if rec.Code != http.StatusAccepted || err != nil || req == nil {
		t.Fatalf("not held: %d %s", rec.Code, rec.Body)
	}
	approveAndRun(t, ts.s, *req)
	if got, _ := ts.st.GetApprovalRequest(ctx, req.ID); got == nil || got.State != "approved" {
		t.Errorf("the approved command did not run: %+v", got)
	}
	// What cannot be held is refused, and the refusal names what can be.
	for _, m := range []string{"shell", "enforce", "reveal", "provisioning"} {
		rec := save(m)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("a policy for %s: %d %s", m, rec.Code, rec.Body)
		}
		for _, can := range gateableModules {
			if !strings.Contains(rec.Body.String(), can) {
				t.Errorf("the refusal for %s does not name %s: %s", m, can, rec.Body)
			}
		}
	}
}

// The Integrations page lists the directory among the connected systems, and
// its dot stayed off however it was set up.
func TestIntegrationsOverviewKnowsTheDirectory(t *testing.T) {
	f := newLeftOutFixture(t)
	before, err := f.st.GetAllSettings(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	set := func(url, enabled string) {
		for k, v := range map[string]string{settingDirectoryURL: url, settingDirectoryEnabled: enabled} {
			if err := f.st.SetSetting(context.Background(), k, v, "test"); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Cleanup(func() { set(before[settingDirectoryURL], before[settingDirectoryEnabled]) })
	for _, c := range []struct {
		url, enabled string
		want         bool
	}{{"", "true", false}, {"ldaps://dc.example.com", "false", false}, {"ldaps://dc.example.com", "true", true}} {
		set(c.url, c.enabled)
		if got := f.s.integrationOverview(f.ctx)["directory"]; got != c.want {
			t.Errorf("%q, enabled %s: %v, want %v", c.url, c.enabled, got, c.want)
		}
	}
	if !strings.Contains(staticPart(t, "settings.html", `card("Identity"`, `card("MDM"`), "o.directory") {
		t.Error("the page does not read it")
	}
}
