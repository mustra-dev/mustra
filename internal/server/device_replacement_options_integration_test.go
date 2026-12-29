package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/groups"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

type replacementFixture struct {
	*softwareRolloutFixture
	s              *Server
	oldID, newID   string
	attrs          map[string]string // name -> ID
	pkgID, product string
}

// newReplacementFixture is an old and a new endpoint, and one package that
// installs what only the old one has.
func newReplacementFixture(t *testing.T) *replacementFixture {
	f := &replacementFixture{softwareRolloutFixture: newSoftwareRolloutFixture(t), attrs: map[string]string{}}
	f.oldID, f.newID = f.ids[0], f.ids[1]
	f.restart()
	ctx := context.Background()
	f.product = "drpopt" + strings.ReplaceAll(idgen.New(""), "-", "")[:12]
	for id, apps := range map[string][]proto.InstalledApp{
		f.oldID: {{Name: "bash", Version: "5.2"}, {Name: f.product, Version: "1"}},
		f.newID: {{Name: "bash", Version: "5.2"}},
	} {
		raw, _ := json.Marshal(apps)
		if err := f.st.UpsertSensorData(ctx, id, string(proto.SensorInstalledApps), time.Now(), raw); err != nil {
			t.Fatal(err)
		}
	}
	admin := &store.User{ID: f.author.ID, Username: f.author.Username, IsAdmin: true}
	if rec := serveGated(f.s, "POST /api/asset-attributes/lifecycle-preset", "POST", "/", "", admin, nil); rec.Code != 200 {
		t.Fatalf("lifecycle preset: %d %s", rec.Code, rec.Body)
	}
	attrs, err := f.st.ListAssetAttributes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range attrs {
		f.attrs[a.Name] = a.ID
	}
	return f
}

// packaged adds a published package for the old endpoint's product.
func (f *replacementFixture) packaged() {
	f.t.Helper()
	ctx := context.Background()
	f.pkgID = idgen.New("sw-")
	if _, err := f.st.UpsertSoftwarePackage(ctx, store.SoftwarePackage{ID: f.pkgID, Kind: store.KindSoftware, Name: f.product,
		Enabled: true, Commands: map[string]store.SoftwareOps{}, Source: "manual", CreatedBy: "test"}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteSoftwarePackage(context.Background(), f.pkgID) })
	rev, err := f.st.SaveDeployDraft(ctx, proto.DeployRevision{ID: idgen.New("rev-"), PackageID: f.pkgID, Label: "1", CreatedBy: "test",
		Definition: proto.DeployDefinition{Version: 1, Variants: []proto.DeployVariant{{ID: "linux", OS: "linux", Version: "1",
			Detection: &proto.DeployCheck{Kind: "app", Name: f.product},
			Actions: map[string]proto.DeployAction{"install": {Steps: []proto.DeployStep{{ID: "s1", Name: "install",
				Script: &proto.DeployScript{Language: "shell", Source: "true", TimeoutSeconds: 60}}}}}}}}})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.PublishDeployRevision(ctx, *rev); err != nil {
		f.t.Fatal(err)
	}
}

func (f *replacementFixture) start(who *store.User, options string) (deviceReplacementView, *httptest.ResponseRecorder) {
	f.t.Helper()
	if options != "" {
		options = "," + options
	}
	rec := serveGated(f.s, "POST /api/device-replacements", "POST", "/api/device-replacements",
		`{"old_agent_id":"`+f.oldID+`","new_agent_id":"`+f.newID+`"`+options+`}`, who, nil)
	var job deviceReplacementView
	_ = json.Unmarshal(rec.Body.Bytes(), &job)
	return job, rec
}

func (f *replacementFixture) mustStart(who *store.User, options string) deviceReplacementView {
	f.t.Helper()
	job, rec := f.start(who, options)
	if rec.Code != 200 {
		f.t.Fatalf("start: %d %s", rec.Code, rec.Body)
	}
	return job
}

// finished waits for a job with nothing left to install, which ends in the
// background.
func (f *replacementFixture) finished(id string) deviceReplacementView {
	f.t.Helper()
	var view deviceReplacementView
	reaches(f.t, "the replacement finishes", func() bool {
		job, err := f.st.GetDeviceReplacement(context.Background(), id)
		if err != nil || job == nil {
			f.t.Fatalf("read job: %v", err)
		}
		view = replacementView(*job)
		return job.FinishedAt != nil
	})
	return view
}

// report ends the job's one install and sweeps.
func (f *replacementFixture) report(job deviceReplacementView, status string) deviceReplacementView {
	f.t.Helper()
	ctx := context.Background()
	if len(job.Items) != 1 || job.Items[0].RunID == "" {
		f.t.Fatalf("items: %+v", job.Items)
	}
	f.finishJob(job.Items[0].RunID, f.newID, status)
	stored, err := f.st.GetDeviceReplacement(ctx, job.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	f.s.finishReplacementIfDone(ctx, *stored, false)
	return f.finished(job.ID)
}

func (f *replacementFixture) value(agentID, attr string) string {
	f.t.Helper()
	v, err := f.st.AttributeValuesFor(context.Background(), agentID)
	if err != nil {
		f.t.Fatal(err)
	}
	return v[f.attrs[attr]]
}

func (f *replacementFixture) set(agentID, attr, value string) {
	f.t.Helper()
	if err := f.st.SetAssetAttributeValue(context.Background(), agentID, f.attrs[attr], value, "test"); err != nil {
		f.t.Fatal(err)
	}
}

func (f *replacementFixture) members(groupID string) []string {
	f.t.Helper()
	g, err := f.st.GetComputerGroup(context.Background(), groupID)
	if err != nil || g == nil {
		f.t.Fatalf("read group: %v", err)
	}
	return g.MemberIDs
}

func (f *replacementFixture) managed(agentID string) bool {
	f.t.Helper()
	list, err := f.st.ListAgents(context.Background(), time.Hour)
	if err != nil {
		f.t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(a store.AgentRecord) bool { return a.AgentID == agentID })
	return i >= 0 && list[i].Managed
}

func results(job deviceReplacementView) string {
	var out []string
	for _, r := range job.OptionResults {
		out = append(out, r.Kind+" "+r.Name+"="+r.Status)
	}
	slices.Sort(out)
	return strings.Join(out, "; ")
}

var replacementPerms = []string{auth.PermDeployManage, auth.PermFleetRead, auth.PermGroupsManage}

// Everything that can be carried over is, once each: the manual group, the
// attributes the new endpoint has no value for, and the request that is
// still approved. The rule group and the other requests are left alone, and
// the old endpoint is settled because all of it worked.
func TestReplacementCarriesOver(t *testing.T) {
	f := newReplacementFixture(t)
	ctx := context.Background()
	who, _ := f.person(nil, replacementPerms...)

	manual, both := staticGroup(t, f.st, "manual", f.oldID, f.ids[2]), staticGroup(t, f.st, "both", f.oldID, f.newID)
	rule, err := f.st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: idgen.New("cgrp-"), Name: "rule " + idgen.New(""), Kind: "dynamic", MatchMode: "all",
		Rules: []groups.Rule{{Field: "hostname", Op: "equals", Value: "ring-" + f.oldID}}, MemberIDs: []string{f.oldID}, CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _, _ = f.st.DeleteComputerGroupAndOrphans(context.Background(), rule.ID) })
	f.set(f.oldID, "owner", "Jane Smith")
	f.set(f.oldID, "location", "Hamburg")
	f.set(f.oldID, "cost", "1200")
	f.set(f.newID, "location", "Berlin")

	pkgs := map[string]string{}
	for _, state := range []string{"approved", "denied", "revoked", "pending"} {
		pkgs[state] = f.commandPackage()
		id := idgen.New("creq-")
		if err := f.st.CreateCatalogRequest(ctx, store.CatalogRequest{ID: id, ItemID: pkgs[state], AgentID: f.oldID, RequestedBy: "jsmith", Reason: "for work"}); err != nil {
			t.Fatal(err)
		}
		decide := state
		if state == "revoked" {
			decide = "approved"
		}
		if state != "pending" {
			if _, err := f.st.DecideCatalogRequest(ctx, id, decide, "alice"); err != nil {
				t.Fatal(err)
			}
		}
		if state == "revoked" {
			if _, err := f.st.RevokeCatalogRequest(ctx, id, "alice"); err != nil {
				t.Fatal(err)
			}
		}
	}

	job := f.finished(f.mustStart(who, `"carry_groups":true,"carry_attributes":true,"carry_requests":true,"retire_old":true,"old_lifecycle_state":"spare"`).ID)
	if job.Status != "completed" || len(job.OptionResults) != 7 {
		t.Fatalf("status %s, results: %s", job.Status, results(job))
	}
	for _, want := range []string{"attribute Location=kept", "attribute Owner=done", "lifecycle_state spare=done", "retire ring-" + f.oldID + "=waiting", "request ringtool " + pkgs["approved"] + "=done"} {
		if !strings.Contains(results(job), want) {
			t.Errorf("no %q in %s", want, results(job))
		}
	}

	if got := f.members(manual); !slices.Equal(got, []string{f.oldID, f.ids[2], f.newID}) {
		t.Errorf("manual group: %v", got)
	}
	if got := f.members(both); len(got) != 2 {
		t.Errorf("group with both already: %v", got)
	}
	if got := f.members(rule.ID); !slices.Equal(got, []string{f.oldID}) {
		t.Errorf("the rule group was written to: %v", got)
	}
	if o, l, c := f.value(f.newID, "owner"), f.value(f.newID, "location"), f.value(f.newID, "cost"); o != "Jane Smith" || l != "Berlin" || c != "" {
		t.Errorf("new endpoint's owner %q, location %q, cost %q", o, l, c)
	}
	for state, pkg := range pkgs {
		has, err := f.st.ApprovedRequestExists(ctx, pkg, f.newID)
		if err != nil || has != (state == "approved") {
			t.Errorf("%s request: approved on the new endpoint %v (%v)", state, has, err)
		}
	}
	copied, err := f.st.ApprovedCatalogRequestsFor(ctx, f.newID)
	if err != nil || len(copied) != 1 || copied[0].DecidedBy != who.Username || copied[0].RequestedBy != "jsmith" || !strings.Contains(copied[0].Reason, "approved by alice") {
		t.Errorf("copied request: %+v %v", copied, err)
	}
	if !f.managed(f.oldID) || f.value(f.oldID, "lifecycle_state") != "spare" {
		t.Errorf("old endpoint: managed %v, state %q", f.managed(f.oldID), f.value(f.oldID, "lifecycle_state"))
	}
	if !strings.Contains(job.OptionResults[len(job.OptionResults)-1].Detail, "still online") {
		t.Errorf("an online endpoint's retirement does not say what it waits for: %+v", job.OptionResults)
	}
	if !strings.Contains(replacementReportText(job.DeviceReplacement, ""), "Attribute Owner: done (Jane Smith)") {
		t.Errorf("report: %s", replacementReportText(job.DeviceReplacement, ""))
	}
	audited := map[string]int{}
	rows, err := f.st.ListAuditEvents(ctx, "", who.Username, "", 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if r.Actor == who.Username {
			audited[r.Action]++
		}
	}
	for action, n := range map[string]int{"group.member_add": 1, "asset_attribute.set": 2, "catalog_request.approved": 1, "asset.retire": 0} {
		if audited[action] != n {
			t.Errorf("%d audit events %s, want %d", audited[action], action, n)
		}
	}

	// Again: everything is there already, and nothing doubles.
	again := f.finished(f.mustStart(who, `"carry_groups":true,"carry_attributes":true,"carry_requests":true`).ID)
	if again.Status != "completed" || strings.Contains(results(again), "=done") {
		t.Errorf("second job: %s %s", again.Status, results(again))
	}
}

// What a job may do is bounded by the caller's rights on both endpoints and
// their permissions. A job that asks for nothing extra needs none of it and
// changes nothing.
func TestReplacementOptionsRespectRights(t *testing.T) {
	f := newReplacementFixture(t)
	f.set(f.oldID, "owner", "Jane Smith")
	group := staticGroup(t, f.st, "manual", f.oldID)

	onlyNew, _ := f.person([]string{staticGroup(t, f.st, "reach new", f.newID)}, replacementPerms...)
	for _, o := range []string{`"carry_groups":true`, `"carry_attributes":true`, `"carry_requests":true`, `"retire_old":true`, `"old_lifecycle_state":"spare"`} {
		if _, rec := f.start(onlyNew, o); rec.Code != http.StatusForbidden && rec.Code != http.StatusNotFound {
			t.Errorf("%s without rights on the old endpoint: %d %s", o, rec.Code, rec.Body)
		}
	}
	noGroups, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
	for o, want := range map[string]int{`"carry_groups":true`: 403, `"carry_attributes":true`: 403, `"old_lifecycle_state":"spare"`: 403, `"carry_requests":true`: 200} {
		if _, rec := f.start(noGroups, o); rec.Code != want {
			t.Errorf("%s without groups.manage: %d %s", o, rec.Code, rec.Body)
		}
	}
	all, _ := f.person(nil, replacementPerms...)
	if _, rec := f.start(all, `"old_lifecycle_state":"on fire"`); rec.Code != http.StatusBadRequest {
		t.Errorf("a state that is not an option: %d %s", rec.Code, rec.Body)
	}

	plain := f.finished(f.mustStart(all, "").ID)
	if plain.Status != "completed" || len(plain.OptionResults) != 0 || !f.managed(f.oldID) || f.value(f.newID, "owner") != "" || len(f.members(group)) != 1 {
		t.Errorf("a plain job did more than install: %s %s", plain.Status, results(plain))
	}

	// A group that decides somebody's access is not theirs to change: the
	// refusal is recorded, and the old endpoint stays.
	reach := staticGroup(t, f.st, "reach", f.oldID, f.newID)
	deciding := staticGroup(t, f.st, "deciding", f.oldID)
	f.person([]string{deciding}, auth.PermFleetRead)
	limited, _ := f.person([]string{reach}, replacementPerms...)
	f.restart()
	job := f.finished(f.mustStart(limited, `"carry_groups":true,"retire_old":true`).ID)
	if job.Status != "partial" || !strings.Contains(results(job), "=refused") || !strings.Contains(results(job), "retire ring-"+f.oldID+"=skipped") {
		t.Errorf("refused group: %s %s", job.Status, results(job))
	}
	if len(f.members(deciding)) != 1 || !f.managed(f.oldID) {
		t.Errorf("deciding group %v, old endpoint managed %v", f.members(deciding), f.managed(f.oldID))
	}
}

// The old endpoint is settled when the install succeeded, not before, not
// when it failed, and not for somebody who has lost the right meanwhile.
func TestReplacementSettlesOldEndpointOnSuccessOnly(t *testing.T) {
	f := newReplacementFixture(t)
	f.packaged()
	ctx := context.Background()
	who, perms := f.person(nil, replacementPerms...)
	options := `"retire_old":true,"old_lifecycle_state":"retired"`
	untouched := func(when string) {
		t.Helper()
		if !f.managed(f.oldID) || f.value(f.oldID, "lifecycle_state") != "" {
			t.Fatalf("%s: managed %v, state %q", when, f.managed(f.oldID), f.value(f.oldID, "lifecycle_state"))
		}
	}

	job := f.mustStart(who, options)
	f.s.finishReplacementIfDone(ctx, job.DeviceReplacement, false)
	untouched("while installing")
	if done := f.report(job, "failed"); done.Status != "failed" || strings.Count(results(done), "=skipped") != 2 {
		t.Fatalf("failed job: %s %s", done.Status, results(done))
	}
	untouched("after a failure")

	job = f.mustStart(who, options)
	perms(auth.PermFleetRead)
	// Not a restart: the start's own check may still be running in the
	// background, and one server closes a job at a time.
	f.s.invalidateAccess()
	if done := f.report(job, "succeeded"); done.Status != "partial" || strings.Count(results(done), "=refused") != 2 {
		t.Fatalf("requester without the permission: %s %s", done.Status, results(done))
	}
	untouched("after the requester lost the permission")

	perms(replacementPerms...)
	f.s.invalidateAccess()
	job = f.mustStart(who, options)
	if done := f.report(job, "succeeded"); done.Status != "completed" || !strings.Contains(results(done), "lifecycle_state retired=done") || !strings.Contains(results(done), "=waiting") {
		t.Fatalf("completed job: %s %s", done.Status, results(done))
	}
	if !f.managed(f.oldID) || f.value(f.oldID, "lifecycle_state") != "retired" {
		t.Fatalf("after success: managed %v, state %q", f.managed(f.oldID), f.value(f.oldID, "lifecycle_state"))
	}

	// Still online, so it is retired only once it has been silent for a day.
	f.s.retireWaiting(ctx, time.Now().Add(time.Hour))
	if got := f.finished(job.ID); !f.managed(f.oldID) || !strings.Contains(results(got), "=waiting") {
		t.Fatalf("an hour later: managed %v, %s", f.managed(f.oldID), results(got))
	}
	f.s.retireWaiting(ctx, time.Now().Add(25*time.Hour))
	if got := f.finished(job.ID); f.managed(f.oldID) || got.Status != "completed" || strings.Count(results(got), "=done") != 2 {
		t.Fatalf("a day later: managed %v, %s %s", f.managed(f.oldID), got.Status, results(got))
	}
	// It was turned on again: the job is over and does not retire it twice.
	if err := f.st.SetAgentManaged(ctx, f.oldID, true, ""); err != nil {
		t.Fatal(err)
	}
	f.s.retireWaiting(ctx, time.Now().Add(50*time.Hour))
	if !f.managed(f.oldID) {
		t.Fatal("retired a second time")
	}

	// The right is checked when it happens, a day after the job.
	job = f.mustStart(who, `"retire_old":true`)
	f.report(job, "succeeded")
	perms(auth.PermFleetRead)
	f.s.invalidateAccess()
	f.s.retireWaiting(ctx, time.Now().Add(25*time.Hour))
	if got := f.finished(job.ID); !f.managed(f.oldID) || got.Status != "partial" || !strings.Contains(results(got), "=refused") {
		t.Fatalf("permission lost while waiting: managed %v, %s %s", f.managed(f.oldID), got.Status, results(got))
	}
}

func TestRetireDue(t *testing.T) {
	finished := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *time.Time { v := finished.Add(d); return &v }
	const day = 24 * time.Hour
	for name, c := range map[string]struct {
		after        time.Duration
		heartbeat    *time.Time
		due, expired bool
	}{
		"asleep overnight":            {after: 12 * time.Hour, heartbeat: at(-time.Minute)},
		"silent a day":                {after: day, heartbeat: at(-time.Minute), due: true},
		"used for a week, then a day": {after: 8 * day, heartbeat: at(7 * day), due: true},
		"used today":                  {after: 8 * day, heartbeat: at(8*day - time.Hour)},
		"still in use after a month":  {after: 31 * day, heartbeat: at(31 * day), expired: true},
		"silent after a month":        {after: 31 * day, heartbeat: at(29 * day), due: true},
		"never heard":                 {after: day, due: true},
	} {
		if due, expired := retireDue(finished.Add(c.after), finished, c.heartbeat); due != c.due || expired != c.expired {
			t.Errorf("%s: due %v, expired %v", name, due, expired)
		}
	}
}

// A server that stopped while copying leaves the results pending: the job
// waits for them, then says so instead of retiring the old endpoint.
func TestReplacementInterruptedCarryOver(t *testing.T) {
	f := newReplacementFixture(t)
	ctx := context.Background()
	who, _ := f.person(nil, replacementPerms...)
	for age, wantDone := range map[time.Duration]bool{time.Minute: false, replacementCarryTimeout + time.Minute: true} {
		o := store.DeviceReplacementOptions{CarryGroups: true, RetireOld: true}
		job := store.DeviceReplacement{ID: idgen.New("drp-"), OldAgentID: f.oldID, OldHostname: "old", NewAgentID: f.newID, NewHostname: "new",
			RequestedBy: who.Username, Source: "console", CreatedAt: time.Now().UTC().Add(-age), Options: o, OptionResults: replacementCarries(o)}
		if err := f.st.CreateDeviceReplacement(ctx, job); err != nil {
			t.Fatal(err)
		}
		stored, err := f.st.GetDeviceReplacement(ctx, job.ID)
		if err != nil || stored == nil {
			t.Fatal(err)
		}
		stored.CreatedAt = job.CreatedAt // the row says now()
		f.s.finishReplacementIfDone(ctx, *stored, false)
		stored, err = f.st.GetDeviceReplacement(ctx, job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if (stored.FinishedAt != nil) != wantDone {
			t.Fatalf("after %s: finished %v", age, stored.FinishedAt)
		}
		if wantDone && results(replacementView(*stored)) != "group =failed; retire old=skipped" {
			t.Errorf("interrupted: %s", results(replacementView(*stored)))
		}
	}
	if !f.managed(f.oldID) {
		t.Error("retired after an interrupted copy")
	}
}

// restart is a new server process, which has read nobody's rights yet.
func (f *replacementFixture) restart() {
	f.t.Helper()
	f.s = f.server()
	f.s.agentHub = newHub()
}

// A server that stopped while sending the installs leaves items nobody will
// send: the job says so instead of running for ever.
func TestReplacementInterruptedWhileSending(t *testing.T) {
	f := newReplacementFixture(t)
	ctx := context.Background()
	who, _ := f.person(nil, replacementPerms...)
	for age, wantDone := range map[time.Duration]bool{time.Minute: false, replacementCarryTimeout + time.Minute: true} {
		job := store.DeviceReplacement{ID: idgen.New("drp-"), OldAgentID: f.oldID, OldHostname: "old", NewAgentID: f.newID, NewHostname: "new",
			RequestedBy: who.Username, Source: "console", Items: []store.DeviceReplacementItem{{PackageID: "p", PackageName: "p", Status: replPending}}}
		if err := f.st.CreateDeviceReplacement(ctx, job); err != nil {
			t.Fatal(err)
		}
		job.CreatedAt = time.Now().UTC().Add(-age)
		f.s.finishReplacementIfDone(ctx, job, false)
		got, err := f.st.GetDeviceReplacement(ctx, job.ID)
		if err != nil || got == nil {
			t.Fatal(err)
		}
		if (got.FinishedAt != nil) != wantDone {
			t.Fatalf("after %s: finished %v", age, got.FinishedAt)
		}
		if wantDone && (got.Items[0].Status != replFailed || !strings.Contains(got.Items[0].Detail, "Interrupted")) {
			t.Errorf("interrupted item: %+v", got.Items[0])
		}
	}
}

// Every item sent is on record before the next one goes, and closing the
// page halfway neither stops the rest nor loses them.
func TestReplacementRecordsEachItemAsItIsSent(t *testing.T) {
	f := newReplacementFixture(t)
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	job := store.DeviceReplacement{ID: idgen.New("drp-"), OldAgentID: f.oldID, OldHostname: "old", NewAgentID: f.newID, NewHostname: "new",
		RequestedBy: "test", Source: "console", Items: []store.DeviceReplacementItem{{PackageID: "a", Status: replPending}, {PackageID: "b", Status: replPending}}}
	if err := f.st.CreateDeviceReplacement(ctx, job); err != nil {
		t.Fatal(err)
	}
	stored := func() []store.DeviceReplacementItem {
		t.Helper()
		got, err := f.st.GetDeviceReplacement(context.Background(), job.ID)
		if err != nil || got == nil {
			t.Fatal(err)
		}
		return got.Items
	}
	sent := 0
	deploy := func(w http.ResponseWriter, r *http.Request) {
		if sent == 1 && stored()[0].RunID != "run-1" {
			t.Errorf("the first item was not on record when the second was sent: %+v", stored()[0])
		}
		leave()
		if err := r.Context().Err(); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		sent++
		fmt.Fprintf(w, `{"run_id":"run-%d"}`, sent)
	}
	f.s.dispatchReplacementItems(deploy, httptest.NewRequest("POST", "/api/device-replacements", nil).WithContext(ctx), &job)
	if got := stored(); got[0].RunID != "run-1" || got[1].RunID != "run-2" {
		t.Errorf("on record: %+v", got)
	}
}
