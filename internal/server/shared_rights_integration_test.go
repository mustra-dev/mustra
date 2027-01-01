package server

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Content is shared: somebody else's schedule, playbook, rollout or Self
// Service offer runs it on endpoints its editor does not manage.

func sharedDefinition() proto.DeployDefinition {
	return proto.DeployDefinition{Version: 2, Kind: store.KindAction, Variants: []proto.DeployVariant{{ID: "linux", OS: "linux",
		Actions: map[string]proto.DeployAction{"run": {Identity: "administrator", DownloadSeconds: 60, Steps: []proto.DeployStep{
			{ID: "run", Name: "Run", Script: &proto.DeployScript{Language: "shell", Source: "true", TimeoutSeconds: 60}}}}}}}}
}

// versioned is a package with one published version.
func (f *rightsFixture) versioned() (pkg, rev string) {
	f.t.Helper()
	p, err := f.st.UpsertSoftwarePackage(f.ctx, store.SoftwarePackage{ID: idgen.New("sw-"), Name: "shared", Kind: store.KindAction,
		Commands: map[string]store.SoftwareOps{}, CreatedBy: f.requester.Username})
	f.must(err)
	f.after(func(context.Context) {
		f.sql(`DELETE FROM deploy_revisions WHERE package_id = $1`, p.ID)
		f.sql(`DELETE FROM software_packages WHERE id = $1`, p.ID)
	})
	rev = f.draft(p.ID, "1.0")
	r, err := f.st.GetDeployRevision(f.ctx, rev)
	f.must(err)
	f.must(f.st.PublishDeployRevision(f.ctx, *r))
	return p.ID, rev
}

func (f *rightsFixture) draft(pkg, label string) string {
	f.t.Helper()
	r, err := f.st.SaveDeployDraft(f.ctx, proto.DeployRevision{ID: idgen.New("rev-"), PackageID: pkg, Label: label,
		Definition: sharedDefinition(), CreatedBy: f.requester.Username})
	f.must(err)
	return r.ID
}

// command is a package without versions.
func (f *rightsFixture) command() string {
	f.t.Helper()
	p, err := f.st.UpsertSoftwarePackage(f.ctx, store.SoftwarePackage{ID: idgen.New("sw-"), Name: "shared command", Kind: store.KindAction,
		Enabled: true, Commands: map[string]store.SoftwareOps{"linux": {Install: "true"}}, CreatedBy: f.requester.Username})
	f.must(err)
	f.after(func(context.Context) { f.sql(`DELETE FROM software_packages WHERE id = $1`, p.ID) })
	return p.ID
}

func (f *rightsFixture) schedule(a store.ScheduledAction) string {
	f.t.Helper()
	a.ID, a.Name, a.Operation, a.Kind, a.TimeOfDay, a.CreatedBy = idgen.New("sch-"), "rights", "run", "daily", "03:00", f.requester.Username
	out, err := f.st.UpsertScheduledAction(f.ctx, a)
	f.must(err)
	f.after(func(ctx context.Context) { _ = f.st.DeleteScheduledAction(ctx, out.ID) })
	return out.ID
}

func (f *rightsFixture) playbook(group, schedule, steps string) {
	f.t.Helper()
	id := idgen.New("pb-")
	f.must(f.st.UpsertPlaybook(f.ctx, store.Playbook{ID: id, Name: "rights", GroupID: group, Steps: []byte(steps),
		ScheduleKind: schedule, TimeOfDay: "03:00", Enabled: true, CreatedBy: f.requester.Username, UpdatedBy: f.requester.Username}, nil))
	f.after(func(ctx context.Context) { _ = f.st.DeletePlaybook(ctx, id) })
}

const publishRoute, retireRoute = "POST /api/deploy/revisions/{revision}/publish", "POST /api/deploy/revisions/{revision}/retire"

// A new version is what everything that follows the latest runs next.
func TestPublishingNeedsRightsOverWhatFollowsTheLatestVersion(t *testing.T) {
	f := newRightsFixture(t)
	for what, use := range map[string]func(pkg string){
		"a schedule": func(pkg string) {
			f.schedule(store.ScheduledAction{PackageID: pkg, FollowLatest: true, GroupIDs: []string{f.bothGroup}})
		},
		"a scheduled playbook": func(pkg string) {
			f.playbook(f.bothGroup, "daily", `[{"kind":"package","package_id":"`+pkg+`","follow_latest":true}]`)
		},
		"Self Service": func(pkg string) {
			f.sql(`UPDATE software_packages SET kind = 'software', self_service = true, self_service_follow_latest = true WHERE id = $1`, pkg)
		},
		"an approved request": func(pkg string) {
			f.sql(`UPDATE software_packages SET self_service_follow_latest = true WHERE id = $1`, pkg)
			id := idgen.New("creq-")
			f.must(f.st.CreateCatalogRequest(f.ctx, store.CatalogRequest{ID: id, ItemID: pkg, AgentID: f.other}))
			_, err := f.st.DecideCatalogRequest(f.ctx, id, "approved", "test")
			f.must(err)
		},
	} {
		pkg, _ := f.versioned()
		use(pkg)
		draft := f.draft(pkg, "2.0")
		f.refused(what, publishRoute, `{}`, "revision", draft)
		if r, err := f.st.GetDeployRevision(f.ctx, draft); err != nil || r == nil || r.Published {
			t.Errorf("%s: the draft is now %+v (%v)", what, r, err)
		}
	}
}

// What a limited role may go on doing with a package others use as well.
func TestPublishingWithinRights(t *testing.T) {
	f := newRightsFixture(t)
	pkg, first := f.versioned()
	f.schedule(store.ScheduledAction{PackageID: pkg, FollowLatest: true, GroupIDs: []string{f.mineGroup}})
	// Pinned to a version, which a new one does not change.
	f.schedule(store.ScheduledAction{PackageID: pkg, RevisionID: first, GroupIDs: []string{f.bothGroup}})
	// Only run by people, who are checked when they run it.
	f.playbook(f.bothGroup, "none", `[{"kind":"package","package_id":"`+pkg+`","follow_latest":true}]`)
	definition, _ := json.Marshal(sharedDefinition())
	f.allowed("save a draft", "POST /api/deploy/packages/{id}/revisions",
		`{"label":"1.5","definition":`+string(definition)+`}`, "id", pkg)
	f.refused("retire the pinned version with it", publishRoute, `{"retire_previous":true}`, "revision", f.draft(pkg, "2.0"))
	second := f.draft(pkg, "3.0")
	f.allowed("publish beside it", publishRoute, `{}`, "revision", second)
	f.refused("retire the pinned version", retireRoute, `{}`, "revision", first)
	f.refused("retire the whole package", retireRoute, `{"entire_package":true}`, "revision", second)
	if r, err := f.st.GetDeployRevision(f.ctx, first); err != nil || r.Retired {
		t.Errorf("the pinned version is now %+v (%v)", r, err)
	}
	f.allowed("retire the version only mine run", retireRoute, `{}`, "revision", second)
}

// Nothing of a package without versions is frozen: its commands, inputs and
// files are read when it runs.
func TestPackageChangesNeedRightsOverItsUsers(t *testing.T) {
	t.Setenv("MUSTRA_PACKAGE_FILE_DIR", t.TempDir())
	f := newRightsFixture(t)
	const edit = `"name":"shared command","kind":"action","enabled":true,"commands":{"linux":{"install":"id"}}`
	upload := func(pkg string) *httptest.ResponseRecorder {
		var b bytes.Buffer
		m := multipart.NewWriter(&b)
		part, _ := m.CreateFormFile("file", "run.sh")
		_, _ = part.Write([]byte("id"))
		_ = m.Close()
		r := httptest.NewRequest("POST", "/api/software/"+pkg+"/files", &b)
		r.Header.Set("Content-Type", m.FormDataContentType())
		r.SetPathValue("id", pkg)
		w := httptest.NewRecorder()
		f.s.handleUploadPackageFile(w, r.WithContext(auth.WithUser(f.ctx, f.op)))
		return w
	}
	file := func(pkg string) string {
		id := idgen.New("pf-")
		_, err := f.st.CreatePackageFile(f.ctx, store.PackageFile{ID: id, PackageID: pkg, Name: "run.sh"})
		f.must(err)
		return id
	}

	theirs := f.command()
	f.schedule(store.ScheduledAction{PackageID: theirs, GroupIDs: []string{f.bothGroup}})
	f.refused("edit its command", "PUT /api/software/{id}", `{`+edit+`}`, "id", theirs)
	f.refused("edit it by the ID in the body", "POST /api/software", `{"ID":"`+theirs+`",`+edit+`}`)
	f.refused("change its settings", "PUT /api/deploy/packages/{id}", `{"enabled":false}`, "id", theirs)
	f.refused("delete it", "DELETE /api/software/{id}", "", "id", theirs)
	f.refused("delete its file", "DELETE /api/software/files/{fileID}", "", "fileID", file(theirs))
	if w := upload(theirs); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "management rights") {
		t.Errorf("add a file: %d %q", w.Code, w.Body)
	}
	if p, err := f.st.GetSoftwarePackage(f.ctx, theirs); err != nil || p == nil || !p.Enabled || p.Commands["linux"].Install != "true" {
		t.Errorf("the package is now %+v (%v)", p, err)
	}

	own := f.command()
	f.schedule(store.ScheduledAction{PackageID: own, GroupIDs: []string{f.mineGroup}})
	f.allowed("edit my own", "PUT /api/software/{id}", `{`+edit+`}`, "id", own)
	f.allowed("disable my own", "PUT /api/deploy/packages/{id}", `{"enabled":false}`, "id", own)
	f.allowed("delete my own file", "DELETE /api/software/files/{fileID}", "", "fileID", file(own))
	if w := upload(own); w.Code != http.StatusOK {
		t.Errorf("add a file to my own: %d %q", w.Code, w.Body)
	}
	f.allowed("create one", "POST /api/software", `{"id":"sw-rights-new",`+edit+`}`)
	f.allowed("delete it", "DELETE /api/software/{id}", "", "id", "sw-rights-new")
}

// An offer without groups is an offer to every endpoint.
func TestOfferingInSelfServiceStaysWithinRights(t *testing.T) {
	f := newRightsFixture(t)
	pkg, _ := f.versioned()
	f.sql(`UPDATE software_packages SET kind = 'software' WHERE id = $1`, pkg)
	const put = "PUT /api/deploy/packages/{id}"
	f.refused("offer it to everybody", put, `{"self_service":true,"group_ids":[]}`, "id", pkg)
	f.refused("offer it to a group I do not manage", put, `{"self_service":true,"group_ids":["`+f.bothGroup+`"]}`, "id", pkg)
	f.allowed("offer it to mine", put, `{"self_service":true,"group_ids":["`+f.mineGroup+`"]}`, "id", pkg)
	f.allowed("rename it", put, `{"name":"renamed"}`, "id", pkg)
	f.allowed("take it back", put, `{"self_service":false,"group_ids":[]}`, "id", pkg)
	f.refused("offer a new one to everybody", "POST /api/software", `{"name":"x","self_service":true,"commands":{"linux":{"install":"true"}}}`)
}

func TestGalleryUpdateNeedsRightsOverWhatRunsIt(t *testing.T) {
	f := newRightsFixture(t)
	entries, err := remediationGallery()
	f.must(err)
	e := entries[0]
	f.sql(`DELETE FROM remediation_imports WHERE gallery_id = $1`, e.ID)
	pkg, _ := f.versioned()
	f.must(f.st.SaveRemediationImport(f.ctx, store.RemediationImport{GalleryID: e.ID, PackageID: pkg, Version: 0, ImportedBy: "test"}))
	f.after(func(context.Context) { f.sql(`DELETE FROM remediation_imports WHERE gallery_id = $1`, e.ID) })
	f.schedule(store.ScheduledAction{PackageID: pkg, FollowLatest: true, GroupIDs: []string{f.bothGroup}})
	f.refused("publish the gallery's version", "POST /api/remediations/{id}/import", `{"package_only":true}`, "id", e.ID)
}

// A restart message a schedule shows restarts the endpoints it is shown on.
func TestMessageChangesNeedRightsOverWhereItIsShown(t *testing.T) {
	f := newRightsFixture(t)
	message := func() string {
		m, err := f.st.UpsertEUNMessage(f.ctx, store.EUNMessage{ID: idgen.New("eun-"), Kind: store.EUNNotice, Name: "rights", Title: "Hello", CountdownMinutes: 15, PostponeMinutes: []int{}, CreatedBy: "test"})
		f.must(err)
		f.after(func(ctx context.Context) { _ = f.st.DeleteEUNMessage(ctx, m.ID) })
		return m.ID
	}
	pkg, _ := f.versioned()
	const put, del = "PUT /api/eun/{id}", "DELETE /api/eun/{id}"
	scheduled, step, own := message(), message(), message()
	f.schedule(store.ScheduledAction{PackageID: pkg, NotifyMessageID: scheduled, GroupIDs: []string{f.bothGroup}})
	f.playbook(f.bothGroup, "daily", `[{"kind":"notify","message_id":"`+step+`"}]`)
	f.schedule(store.ScheduledAction{PackageID: pkg, NotifyMessageID: own, GroupIDs: []string{f.mineGroup}})
	for what, id := range map[string]string{"a schedule's": scheduled, "a playbook's": step} {
		f.refused("make a restart of "+what, put, `{"kind":"restart","countdown_minutes":1}`, "id", id)
		f.refused("delete "+what, del, "", "id", id)
		if m, err := f.st.GetEUNMessage(f.ctx, id); err != nil || m == nil || m.Kind != store.EUNNotice {
			t.Errorf("%s message is now %+v (%v)", what, m, err)
		}
	}
	f.allowed("edit mine", put, `{"title":"Hi"}`, "id", own)
	f.allowed("delete mine", del, "", "id", own)
}

// A plan is the brake of every schedule that rolls out through it.
func TestPlanChangesNeedRightsOverItsSchedules(t *testing.T) {
	f := newRightsFixture(t)
	const put, body = "PUT /api/deployment-plans/{id}", `{"name":"rights","rings":[{"name":"All","percent":100}]}`
	pkg, _ := f.versioned()
	software, patch, own := f.plan(), f.plan(), f.plan()
	f.schedule(store.ScheduledAction{PackageID: pkg, PlanID: software, GroupIDs: []string{f.bothGroup}})
	sched, err := f.st.CreatePatchSchedule(f.ctx, store.PatchSchedule{ID: idgen.New("psch-"), Name: "rights", Kind: "daily", TimeOfDay: "03:00",
		TargetAgents: []string{f.mine, f.other}, PlanID: patch, CreatedBy: f.requester.Username})
	f.must(err)
	f.after(func(ctx context.Context) { _ = f.st.DeletePatchSchedule(ctx, sched.ID) })
	f.schedule(store.ScheduledAction{PackageID: pkg, PlanID: own, GroupIDs: []string{f.mineGroup}})
	f.refused("a software schedule's", put, body, "id", software)
	f.refused("a patch schedule's", put, body, "id", patch)
	f.allowed("mine", put, body, "id", own)
	f.allowed("one nothing uses", put, body, "id", f.plan())
}

// A survey keeps the answers of everybody it was sent to.
func TestSurveyChangesNeedRightsOverWhomItAsked(t *testing.T) {
	f := newRightsFixture(t)
	survey := func(agents ...string) string {
		v, err := f.st.UpsertSurvey(f.ctx, store.Survey{ID: idgen.New("svy-"), Name: "rights", Title: "Rights", CreatedBy: "test",
			Questions: []proto.SurveyQuestion{{ID: "q1", Kind: "text", Text: "How?"}}})
		f.must(err)
		f.after(func(ctx context.Context) { _ = f.st.DeleteSurvey(ctx, v.ID) })
		for _, a := range agents {
			f.must(f.st.RecordSurveySend(f.ctx, v.ID, a, idgen.New("run-")))
		}
		return v.ID
	}
	theirs, own := survey(f.mine, f.other), survey(f.mine)
	f.refused("edit theirs", "PUT /api/surveys/{id}", `{"title":"x"}`, "id", theirs)
	f.refused("delete theirs", "DELETE /api/surveys/{id}", "", "id", theirs)
	f.allowed("edit mine", "PUT /api/surveys/{id}", `{"title":"x"}`, "id", own)
	f.allowed("delete mine", "DELETE /api/surveys/{id}", "", "id", own)
}

// The connection decides which secret a renewal writes to the endpoint.
func TestCredentialConnectionChangesNeedRightsOverItsEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	connection := func(agent string) string {
		c := store.AppCredConnection{ID: idgen.New("acc-"), Kind: "entra", Name: "rights", Config: map[string]string{}, Secret: "sealed", CreatedBy: "test"}
		f.must(f.st.SaveAppCredConnection(f.ctx, c))
		f.after(func(ctx context.Context) { _ = f.st.DeleteAppCredConnection(ctx, c.ID) })
		cred := store.AppCredential{ID: idgen.New("apc-"), ConnectionID: c.ID, Kind: c.Kind, AppName: "rights", CredType: "secret",
			Mode: "push", PushAgentID: agent, PushPath: "/etc/app/secret", State: "ok", CreatedBy: "test"}
		f.must(f.st.SaveAppCredential(f.ctx, cred))
		f.after(func(ctx context.Context) { f.sql(`DELETE FROM app_credentials WHERE id = $1`, cred.ID) })
		return c.ID
	}
	theirs, own := connection(f.other), connection(f.mine)
	f.refused("point it elsewhere", "PUT /api/certificates/apps/connections/{id}", `{"name":"x"}`, "id", theirs)
	f.refused("delete it", "DELETE /api/certificates/apps/connections/{id}", "", "id", theirs)
	f.allowed("delete my own", "DELETE /api/certificates/apps/connections/{id}", "", "id", own)
}

// Deleting an attribute takes its value off every endpoint, and with it
// their place in the groups that ask for one.
func TestDeletingAnAttributeNeedsRightsOverItsEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	f.op = f.scopedUser(f.mineGroup, auth.PermFleetRead, auth.PermGroupsManage)
	attribute := func(agent string) string {
		id := idgen.New("attr-")
		f.must(f.st.UpsertAssetAttribute(f.ctx, store.AssetAttribute{ID: id, Name: "rights_" + strings.ToLower(id[5:13]), Label: "Rights", Kind: "text", CreatedBy: "test"}))
		f.after(func(ctx context.Context) { _ = f.st.DeleteAssetAttribute(ctx, id) })
		f.must(f.st.SetAssetAttributeValue(f.ctx, agent, id, "prod", "test"))
		return id
	}
	const del = "DELETE /api/asset-attributes/{id}"
	f.refused("one set on another endpoint", del, "", "id", attribute(f.other))
	f.allowed("one only mine have", del, "", "id", attribute(f.mine))
}

// A push installs the agent again, as root, on whatever answers there.
func TestPushingToAnEndpointNeedsRightsOverIt(t *testing.T) {
	f := newRightsFixture(t)
	f.sql(`UPDATE agents SET ips = '{192.0.2.7}', hostname = 'rights-other' WHERE agent_id = $1`, f.other)
	f.sql(`UPDATE agents SET ips = '{192.0.2.8}' WHERE agent_id = $1`, f.mine)
	const push = "POST /api/deploy/push"
	for _, target := range []string{"192.0.2.7", " 192.0.2.7 ", "::ffff:192.0.2.7", "Rights-Other", "rights-other.example.invalid"} {
		f.refused("push to "+target, push, `{"target":"`+target+`","credential_id":"none"}`)
	}
	for _, target := range []string{"192.0.2.8", "192.0.2.9"} {
		if w := f.send(push, `{"target":"`+target+`","credential_id":"none"}`); w.Code == http.StatusForbidden {
			t.Errorf("push to %s: %d %q", target, w.Code, w.Body)
		}
	}
}

// What the Self Service window looks like is one setting for every endpoint.
func TestSelfServiceWindowSettingsTakeTheWholeFleet(t *testing.T) {
	f := newRightsFixture(t)
	was, _ := f.st.GetSetting(f.ctx, settingSelfServiceBranding)
	help, _ := f.st.GetSetting(f.ctx, settingSelfServiceHelp)
	f.after(func(ctx context.Context) {
		_ = f.st.SetSetting(ctx, settingSelfServiceBranding, was, "test")
		_ = f.st.SetSetting(ctx, settingSelfServiceHelp, help, "test")
	})
	f.refused("its look", "PUT /api/selfservice/branding", `{"app_name":"x"}`)
	f.refused("its help form", "PUT /api/selfservice/help", `{"enabled":false}`)
	f.op = f.user(auth.PermFleetRead, auth.PermDeployManage)
	f.allowed("its help form, over the whole fleet", "PUT /api/selfservice/help", `{"enabled":true}`)
}
