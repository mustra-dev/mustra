package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func (f *softwareRolloutFixture) agentsReply() (statuses map[string]string, details []string) {
	f.t.Helper()
	statuses = map[string]string{}
	rows, err := testConn(f.t).Query(context.Background(), `SELECT agent_id, status, detail FROM agent_actions WHERE agent_id = ANY($1)`, f.ids)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, status, detail string
		if err := rows.Scan(&id, &status, &detail); err != nil {
			f.t.Fatal(err)
		}
		statuses[id] = status
		details = append(details, detail)
	}
	return statuses, details
}

// A package adopted from inventory is saved disabled, to be read before it
// can be deployed. Its commands went out all the same.
func TestDisabledCommandPackageIsNotSent(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	pkg := f.commandPackage()
	target, _ := json.Marshal(f.ids)
	body := `{"package_id":"` + pkg + `","operation":"install","agent_ids":` + string(target)
	// The first ring may be sent before the package is disabled; the second
	// must not be.
	planned := f.deploy(s, body+`,"plan_id":"`+f.plan(store.Ring{Name: "one", Percent: 34}, store.Ring{Name: "all", Percent: 100})+`"}`)
	f.exec(`UPDATE software_packages SET enabled = false WHERE id = $1`, pkg)

	rec := serveGated(s, "POST /api/software/deploy", "POST", "/", body+`}`, f.author, nil)
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "disabled") {
		t.Errorf("deploy: %d %s", rec.Code, rec.Body)
	}
	act := store.ScheduledAction{ID: "x", PackageID: pkg, Operation: "install", AgentIDs: f.ids, CreatedBy: f.author.Username}
	if _, _, err := s.fireScheduledAction(t.Context(), act, "test"); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Errorf("schedule: %v", err)
	}
	if status, detail := s.stepPackage(t.Context(), idgen.New("run-"), playbookStep{Kind: "package", PackageID: pkg}, store.AgentRecord{AgentID: f.ids[0], OS: "linux"}, "test"); status != "failed" || !strings.Contains(detail, "disabled") {
		t.Errorf("playbook step: %s %s", status, detail)
	}
	r := f.until(s, planned.RolloutID, "halted", func(r *store.RingRollout) bool { return r.Status != "running" })
	if r.Status != "halted" {
		t.Errorf("the rollout is %s", r.Status)
	}
	if sent := f.broker.counts(); len(sent) == len(f.ids) {
		t.Errorf("commands sent: %v", sent)
	}
}

// Without the files a package needs its command is not run, and the token
// each endpoint gets is made when it is that endpoint's turn: they expire.
func TestCommandsAreNotSentWithoutTheirFiles(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	s.dlTokens = newDownloadTokens()
	pkgID := f.commandPackage()
	if _, err := f.st.CreatePackageFile(t.Context(), store.PackageFile{ID: idgen.New("file-"), PackageID: pkgID, Name: "tool.deb", SizeBytes: 3, SHA256: strings.Repeat("a", 64)}); err != nil {
		t.Fatal(err)
	}
	pkg, err := f.st.GetSoftwarePackage(t.Context(), pkgID)
	if err != nil {
		t.Fatal(err)
	}
	var targets []applicabilityRow
	for _, id := range f.ids {
		targets = append(targets, applicabilityRow{AgentID: id, OS: "linux"})
	}
	if err := f.st.SetSetting(t.Context(), settingAgentPublicURL, "", "test"); err != nil {
		t.Fatal(err)
	}
	s.trust = &agentTrust{}
	s.runSoftwareDeployment(t.Context(), *pkg, "install", targets, idgen.New("run-"), "test", true, 0)
	statuses, details := f.agentsReply()
	for _, id := range f.ids {
		if statuses[id] != "failed" {
			t.Errorf("%s is %q, want failed", id, statuses[id])
		}
	}
	if sent := f.broker.counts(); len(sent) != 0 || !strings.Contains(strings.Join(details, " "), "console URL") {
		t.Errorf("commands sent: %v; said %q", sent, details)
	}

	s.trust = &agentTrust{publicURLEnv: "https://console.example.com"}
	s.runSoftwareDeployment(t.Context(), *pkg, "install", targets, idgen.New("run-"), "test", true, 0)
	urls := map[string]bool{}
	f.broker.mu.Lock()
	defer f.broker.mu.Unlock()
	for _, id := range f.ids {
		for _, c := range f.broker.sent[id] {
			for _, file := range c.Files {
				urls[file.URL] = true
			}
		}
	}
	if len(urls) != len(f.ids) {
		t.Errorf("%d download links for %d endpoints", len(urls), len(f.ids))
	}
}

// A restart loses the endpoints still queued. The run has to show them, not
// read as succeeded because those that had their turn did.
func TestQueuedEndpointsAreOnRecordBeforeTheirTurn(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	for range softwareSendsAtOnce {
		id := idgen.New("agt-")
		if err := f.st.UpsertOnRegister(t.Context(), id, proto.AgentInfo{Hostname: id, OS: "linux", Arch: "amd64"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteAgent(context.Background(), id) })
		f.ids = append(f.ids, id)
	}
	pkg, err := f.st.GetSoftwarePackage(t.Context(), f.commandPackage())
	if err != nil {
		t.Fatal(err)
	}
	var targets []applicabilityRow
	f.broker.mu.Lock()
	for _, id := range f.ids {
		f.broker.mute[id] = true
		targets = append(targets, applicabilityRow{AgentID: id, OS: "linux"})
	}
	f.broker.mu.Unlock()
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.runSoftwareDeployment(ctx, *pkg, "install", targets, idgen.New("run-"), "test", true, 0)
	}()
	for deadline := time.Now().Add(10 * time.Second); len(f.broker.counts()) < softwareSendsAtOnce && time.Now().Before(deadline); {
		time.Sleep(20 * time.Millisecond)
	}
	statuses, _ := f.agentsReply()
	if len(statuses) != len(f.ids) {
		t.Errorf("%d of %d endpoints on record while the first %d are at work", len(statuses), len(f.ids), softwareSendsAtOnce)
	}
	stop()
	<-done
}

// An endpoint the package has no command for was counted by a schedule and
// then never heard of again.
func TestScheduleCountsOnlyEndpointsWithACommand(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	pkg := f.commandPackage() // it has no remove command
	f.exec(`UPDATE software_packages SET detect = '{"app_name":"hunttool","match":"exact"}' WHERE id = $1`, pkg)
	for _, id := range f.ids {
		if err := f.st.UpsertSensorData(t.Context(), id, string(proto.SensorInstalledApps), time.Now(), []byte(`[{"name":"hunttool","version":"1"}]`)); err != nil {
			t.Fatal(err)
		}
	}
	act := store.ScheduledAction{ID: "x", PackageID: pkg, Operation: "remove", AgentIDs: f.ids, CreatedBy: f.author.Username}
	if _, n, err := s.fireScheduledAction(t.Context(), act, "test"); err != errNoTargets {
		t.Errorf("fired on %d endpoints: %v", n, err)
	}
}

func TestStaticGroupCountsTheEndpointsThatAreThere(t *testing.T) {
	ts := newMDMTestServer(t)
	who := ts.user(t, nil, auth.PermFleetRead, auth.PermGroupsManage)
	id := idgen.New("agt-")
	if err := ts.st.UpsertOnRegister(t.Context(), id, proto.AgentInfo{Hostname: id, OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ts.st.DeleteAgent(context.Background(), id) })
	group := staticGroup(t, ts.st, "hunt", id, "agt-removed-long-ago")
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM computer_groups WHERE id = $1`, group) })
	var out listComputerGroupsResponse
	rec := ts.call(t, who, "GET /api/groups", "", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	i := slices.IndexFunc(out.Groups, func(g groupView) bool { return g.ID == group })
	if i < 0 || out.Groups[i].MemberCount != 1 {
		t.Errorf("group %d of %d: %+v, want one member", i, len(out.Groups), out.Groups)
	}
}

func TestAttributeValuesAreStoredAsChecked(t *testing.T) {
	ts := newMDMTestServer(t)
	who := ts.user(t, nil, auth.PermFleetRead, auth.PermGroupsManage)
	id, attr := idgen.New("agt-"), idgen.New("attr-")
	if err := ts.st.UpsertOnRegister(t.Context(), id, proto.AgentInfo{Hostname: id, OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	if err := ts.st.UpsertAssetAttribute(t.Context(), store.AssetAttribute{ID: attr, Name: "hunt_dept", Label: "Dept", Kind: "text"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = ts.st.DeleteAssetAttribute(context.Background(), attr)
		_ = ts.st.DeleteAgent(context.Background(), id)
	})
	rec := ts.call(t, who, "PUT /api/agents/{id}/attributes", id, `{"`+attr+`":" Finance "}`)
	var out agentAttributesResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Values[attr] != "Finance" {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}

// Scripts leave "enabled" out, and got a package that could not be deployed.
func TestPackageSavedWithoutEnabled(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	save := func(route, method, id, extra string) store.SoftwarePackage {
		t.Helper()
		rec := serveGated(s, route, method, "/", `{"name":"script made `+f.ids[0]+`","commands":{"linux":{"install":"true"}}`+extra+`}`, f.author, map[string]string{"id": id})
		var pkg store.SoftwarePackage
		if err := json.Unmarshal(rec.Body.Bytes(), &pkg); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", route, rec.Code, rec.Body)
		}
		return pkg
	}
	pkg := save("POST /api/software", "POST", "", "")
	t.Cleanup(func() { f.exec(`DELETE FROM software_packages WHERE id = $1`, pkg.ID) })
	if !pkg.Enabled {
		t.Error("a new package is disabled")
	}
	const update = "PUT /api/software/{id}"
	if save(update, "PUT", pkg.ID, `,"enabled":false`).Enabled {
		t.Error("the package was not disabled")
	}
	if save(update, "PUT", pkg.ID, "").Enabled {
		t.Error("an update that does not mention it enabled the package")
	}
	if !save(update, "PUT", pkg.ID, `,"enabled":true`).Enabled {
		t.Error("the package was not enabled")
	}
	if !save(update, "PUT", pkg.ID, "").Enabled {
		t.Error("an update that does not mention it disabled the package")
	}
}
