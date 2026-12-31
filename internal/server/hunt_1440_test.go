package server

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/groups"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/patchpolicy"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// ask sends one request to a handler as u and answers what came back.
func ask(h http.HandlerFunc, u *store.User, method, target, body string, path ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	for i := 0; i+1 < len(path); i += 2 {
		r.SetPathValue(path[i], path[i+1])
	}
	rec := httptest.NewRecorder()
	h(rec, r.WithContext(auth.WithUser(context.Background(), u)))
	return rec
}

// Every form of since that Postgres reads keeps working, and anything else
// is the caller's mistake, however long it is.
func TestAuditSinceThatIsNoTimeIsRefused(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	for since, want := range map[string]int{
		"":                                      200,
		"2026-01-31":                            200,
		"2026-01-31T10:00:00Z":                  200,
		"2026-01-31 10:00:00+02":                200,
		time.Now().Format(time.RFC3339Nano):     200,
		"soon":                                  400,
		"2026-01-31 No/Where":                   400,
		"2026-01-31\x00":                        400,
		"9999999-01-01":                         400,
		strings.Repeat("x", 200<<10):            400,
		"2026-01-31 " + strings.Repeat("9", 50): 400,
	} {
		rec := ask(s.handleAuditEvents, f.author, "GET", "/api/audit?limit=1&since="+url.QueryEscape(since), "")
		if rec.Code != want || rec.Body.Len() > 64<<10 {
			t.Errorf("since %.40q: %d, want %d (%.200s)", since, rec.Code, want, rec.Body)
		}
	}
}

// An endpoint that is no longer managed is not nagged about, whichever way
// it was retired.
func TestWarrantyWarningsLeaveOutRetiredEndpoints(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	end := time.Now().AddDate(0, 0, 10).Format("2006-01-02")
	f.exec(`INSERT INTO asset_attributes (id, name, label, kind, created_by) VALUES ('attr-warranty-1440', 'warranty_end', 'Warranty end', 'date', 'test') ON CONFLICT DO NOTHING`)
	for _, id := range f.ids {
		f.exec(`INSERT INTO asset_attribute_values (agent_id, attribute_id, value) SELECT $1, id, $2 FROM asset_attributes WHERE name = 'warranty_end'`, id, end)
	}
	if err := f.st.SetAgentManaged(ctx, f.ids[0], false, "manual"); err != nil {
		t.Fatal(err)
	}
	s.checkWarranties(ctx)
	warned := func(id string) int {
		return f.count(`SELECT count(*) FROM notifications WHERE title LIKE 'Warranty %' AND title LIKE '%ring-' || $1`, id)
	}
	if warned(f.ids[0]) != 0 || warned(f.ids[1]) != 1 {
		t.Errorf("warnings: %d for the retired endpoint, %d for one in service", warned(f.ids[0]), warned(f.ids[1]))
	}
	// Taken back into service, it is warned about after all.
	if err := f.st.SetAgentManaged(ctx, f.ids[0], true, ""); err != nil {
		t.Fatal(err)
	}
	s.checkWarranties(ctx)
	if warned(f.ids[0]) != 1 || warned(f.ids[1]) != 1 {
		t.Errorf("after restoring: %d and %d", warned(f.ids[0]), warned(f.ids[1]))
	}
}

// A new group's name is bounded. One saved before the limit can still be
// edited, and only a new name has to be shorter.
func TestGroupNameLength(t *testing.T) {
	f := newLeftOut(t)
	f.exec(`UPDATE computer_groups SET name = repeat('é', 300) || $1 WHERE id = $1`, f.group)
	long := strings.Repeat("é", 300) + f.group
	post := func(id, name string) int {
		body, _ := json.Marshal(map[string]any{"id": id, "name": name, "kind": "static", "member_ids": f.ids[:1]})
		return serveGated(f.s, "POST /api/groups", "POST", "/", string(body), f.admin, nil).Code
	}
	tag := f.group[len(f.group)-8:]
	t.Cleanup(func() { f.exec(`DELETE FROM computer_groups WHERE name LIKE '%' || $1`, tag) })
	for _, c := range []struct {
		id, name string
		want     int
	}{
		{"", strings.Repeat("é", 92) + tag, 200},
		{"", strings.Repeat("é", 93) + tag, 400},
		{f.group, long, 200},
		{f.group, "x" + long, 400},
		{f.group, "short " + tag, 200},
		{f.group, long, 400},
	} {
		if got := post(c.id, c.name); got != c.want {
			t.Errorf("%q named %.20q (%d characters): %d, want %d", c.id, c.name, utf8.RuneCountInString(c.name), got, c.want)
		}
	}
}

// discoverSQL is the query the list was made with before it was put
// together in Go: slow on a large fleet, and the answer to compare with.
const discoverSQL = `
WITH apps AS (
  SELECT sd.agent_id,
         a.os                                    AS os,
         app->>'name'                            AS name,
         -- Agents report the publisher as "publisher" (Windows, macOS); "vendor"
         -- was never sent, so every row came back without one.
         coalesce(nullif(app->>'publisher', ''), app->>'vendor', '') AS vendor,
         coalesce(app->>'version', '')           AS version
  FROM agent_sensor_data sd
  JOIN agents a ON a.agent_id = sd.agent_id
  CROSS JOIN LATERAL jsonb_array_elements(sd.data) AS app
  WHERE sd.sensor = 'installed_apps'
    AND jsonb_typeof(sd.data) = 'array'
    AND coalesce(app->>'name', '') <> ''
)
SELECT name,
       (array_agg(vendor ORDER BY vendor DESC))[1]              AS vendor,
       array_agg(DISTINCT version) FILTER (WHERE version <> '') AS versions,
       count(DISTINCT agent_id)                                 AS device_count,
       array_agg(DISTINCT os)                                   AS platforms,
       count(*) OVER ()                                         AS total
FROM apps
GROUP BY name
HAVING count(DISTINCT agent_id) >= $1
ORDER BY count(DISTINCT agent_id) DESC, lower(name)
`

// The list of discovered software says what the query said, in its order.
func TestDiscoveredSoftwareIsWhatTheQueryFound(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx, rnd := context.Background(), rand.New(rand.NewPCG(1440, 1))
	names := []string{"zip", "Zip", "éclair", "Eclair", "eclair", "_x", "x-1", "x 1", "7-Zip (x64)", "Ärger", "日本語", "a\"b", " lead", "İstanbul"}
	texts := []string{"", "1.10", "1.9", "a", "B", "ä", "_", "1.0-1ubuntu2", "Zeta Ltd.", "zeta"}
	for i, id := range f.ids {
		var apps []map[string]any
		for range 40 {
			app := map[string]any{"name": names[rnd.IntN(len(names))], "version": texts[rnd.IntN(len(texts))]}
			for _, key := range []string{"publisher", "vendor"} {
				if rnd.IntN(3) > 0 {
					app[key] = texts[rnd.IntN(len(texts))]
				}
			}
			apps = append(apps, app)
		}
		apps = append(apps, map[string]any{"name": "", "version": "9"}, map[string]any{"version": "8"}, map[string]any{"name": nil}, nil)
		raw, _ := json.Marshal(apps)
		if i == 2 {
			raw = []byte(`"not a list"`)
		}
		if err := f.st.UpsertSensorData(ctx, id, string(proto.SensorInstalledApps), time.Now(), raw); err != nil {
			t.Fatal(err)
		}
	}
	conn, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	s := f.server()
	for least := 1; least <= 3; least++ {
		rows, err := conn.Query(ctx, discoverSQL, least)
		if err != nil {
			t.Fatal(err)
		}
		want, total := []store.DiscoveredSoftware{}, 0
		for rows.Next() {
			var d store.DiscoveredSoftware
			if err := rows.Scan(&d.Name, &d.Vendor, &d.Versions, &d.DeviceCount, &d.Platforms, &total); err != nil {
				t.Fatal(err)
			}
			if d.Versions == nil {
				d.Versions = []string{}
			}
			want = append(want, d)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		got, n, err := s.discoverInstalledSoftware(ctx, least)
		if err != nil || n != total || len(got) != len(want) {
			t.Fatalf("on %d endpoints: %d of %d, want %d of %d (%v)", least, len(got), n, len(want), total, err)
		}
		// Names equal but for their case have no order among themselves.
		order := func(a, b store.DiscoveredSoftware) int {
			return cmp.Or(cmp.Compare(b.DeviceCount, a.DeviceCount), cmp.Compare(a.Name, b.Name))
		}
		for i := range want {
			if !strings.EqualFold(got[i].Name, want[i].Name) || got[i].DeviceCount != want[i].DeviceCount {
				t.Errorf("place %d: %q, want %q", i, got[i].Name, want[i].Name)
			}
		}
		slices.SortFunc(got, order)
		slices.SortFunc(want, order)
		if !reflect.DeepEqual(got, want) {
			t.Errorf("on %d endpoints:\n got %+v\nwant %+v", least, got, want)
		}
	}
}

// The applications kept in memory are never behind the database: a rule
// answers from the snapshot stored last, even one carrying the same time.
func TestGroupsFollowTheLatestApplications(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx, at := f.server(), context.Background(), time.Now().UTC().Truncate(time.Second)
	app := idgen.New("app-")
	group := func(rules ...groups.Rule) store.ComputerGroup {
		return store.ComputerGroup{ID: "cgrp-x", Kind: "dynamic", MatchMode: "all", Rules: rules}
	}
	named := group(groups.Rule{Field: "installed_apps.name", Op: groups.OpEquals, Value: app})
	members := func(step string, g store.ComputerGroup, want ...string) {
		t.Helper()
		got, err := s.resolveGroupMembers(ctx, g)
		if err != nil {
			t.Fatal(err)
		}
		got = slices.DeleteFunc(got, func(id string) bool { return !slices.Contains(f.ids, id) })
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", step, got, want)
		}
	}
	members("nobody reported", named)
	putSnapshot(t, f.st, f.ids[0], proto.SensorInstalledApps, at, []proto.InstalledApp{{Name: app, Version: "1", Source: "dpkg"}})
	putSnapshot(t, f.st, f.ids[1], proto.SensorInstalledApps, at, []proto.InstalledApp{{Name: app, Version: "1", Source: "rpm"}})
	members("two report it", named, f.ids[0], f.ids[1])
	// Fields that are not kept are read, for the same rows.
	members("by source", group(groups.Rule{Field: "installed_apps.name", Op: groups.OpEquals, Value: app},
		groups.Rule{Field: "installed_apps.source", Op: groups.OpEquals, Value: "rpm"}), f.ids[1])
	members("without it", group(groups.Rule{Field: "installed_apps.name", Op: groups.OpNotEquals, Value: app}))
	putSnapshot(t, f.st, f.ids[0], proto.SensorInstalledApps, at, []proto.InstalledApp{{Name: "other", Version: "1"}})
	members("one removed it", named, f.ids[1])
	members("without it now", group(groups.Rule{Field: "installed_apps.name", Op: groups.OpNotEquals, Value: app}), f.ids[0])
	if err := f.st.DeleteAgent(ctx, f.ids[1]); err != nil {
		t.Fatal(err)
	}
	members("the other is gone", named)
}

// presenceSQL is the query the software inventory was read with before.
const presenceSQL = `
SELECT p.agent_id, a.hostname, a.os, coalesce(a.last_heartbeat > now() - $1::interval, false),
       p.product_key, p.name, p.vendor, p.version, p.executable, p.install_date, coalesce(p.last_used_reported, '0001-01-01Z'), p.first_seen
FROM software_presence p JOIN agents a ON a.agent_id = p.agent_id
WHERE p.removed_at IS NULL AND (a.managed OR (a.retired_reason = 'offline' AND a.retired_at > now() - interval '30 days'))
ORDER BY p.product_key, a.hostname, a.agent_id`

func TestPresenceIsWhatTheQueryFound(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx, now := context.Background(), time.Now().UTC().Truncate(time.Second)
	for i, id := range f.ids {
		rows := []store.PresenceRow{
			{ProductKey: "firefox", Name: []string{"firefox", "Mozilla Firefox", "firefox"}[i], Vendor: "Mozilla", Version: fmt.Sprint(120 + i%2), Executable: "firefox"},
			{ProductKey: "Zip", Name: "Zip"}, {ProductKey: "zip", Name: "zip", InstallDate: "2026-01-02", LastUsedReported: now},
			{ProductKey: "éditeur", Name: "Éditeur"},
		}
		if err := f.st.UpsertPresence(ctx, id, now, rows[:len(rows)-i]); err != nil {
			t.Fatal(err)
		}
	}
	f.exec(`UPDATE agents SET managed = false, retired_at = now(), retired_reason = 'offline' WHERE agent_id = $1`, f.ids[1])
	conn, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	check := func(least int) {
		t.Helper()
		rows, err := conn.Query(ctx, presenceSQL, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		var want, got []store.PresenceRow
		for rows.Next() {
			var r store.PresenceRow
			if err := rows.Scan(&r.AgentID, &r.Hostname, &r.OS, &r.Online, &r.ProductKey, &r.Name, &r.Vendor, &r.Version, &r.Executable, &r.InstallDate, &r.LastUsedReported, &r.FirstSeen); err != nil {
				t.Fatal(err)
			}
			want = append(want, r)
		}
		if err := f.st.EachPresence(ctx, time.Hour, func(r store.PresenceRow) { got = append(got, r) }); err != nil {
			t.Fatal(err)
		}
		if len(want) < least || len(got) != len(want) {
			t.Fatalf("%d rows, want %d", len(got), len(want))
		}
		for i := range want {
			g, w := got[i], want[i]
			if !g.FirstSeen.Equal(w.FirstSeen) || !g.LastUsedReported.Equal(w.LastUsedReported) {
				t.Errorf("row %d times: %v %v, want %v %v", i, g.FirstSeen, g.LastUsedReported, w.FirstSeen, w.LastUsedReported)
			}
			g.FirstSeen, g.LastUsedReported, w.FirstSeen, w.LastUsedReported = time.Time{}, time.Time{}, time.Time{}, time.Time{}
			if g != w {
				t.Errorf("row %d: %+v, want %+v", i, g, w)
			}
		}
	}
	check(9)
	// Retired by hand, its software no longer counts.
	f.exec(`UPDATE agents SET retired_reason = 'manual' WHERE agent_id = $1`, f.ids[1])
	check(6)
}

// published is a package with one published version for Linux.
func (f *softwareRolloutFixture) published(operations ...string) (store.SoftwarePackage, proto.DeployRevision) {
	f.t.Helper()
	ctx, id := context.Background(), idgen.New("sw-")
	if _, err := f.st.UpsertSoftwarePackage(ctx, store.SoftwarePackage{ID: id, Kind: store.KindSoftware, Name: "published " + id,
		Enabled: true, Commands: map[string]store.SoftwareOps{}, Source: "manual", CreatedBy: "test"}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteSoftwarePackage(context.Background(), id) })
	actions := map[string]proto.DeployAction{}
	for _, op := range operations {
		actions[op] = proto.DeployAction{Steps: []proto.DeployStep{{ID: "s1", Name: op, Script: &proto.DeployScript{Language: "shell", Source: "true", TimeoutSeconds: 60}}}}
	}
	rev, err := f.st.SaveDeployDraft(ctx, proto.DeployRevision{ID: idgen.New("rev-"), PackageID: id, Label: "1", CreatedBy: "test",
		Definition: proto.DeployDefinition{Version: 1, Variants: []proto.DeployVariant{{ID: "linux", OS: "linux", Version: "1",
			Detection: &proto.DeployCheck{Kind: "app", Name: id}, Actions: actions}}}})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.PublishDeployRevision(ctx, *rev); err != nil {
		f.t.Fatal(err)
	}
	pkg, err := f.st.GetSoftwarePackage(ctx, id)
	if err != nil || pkg == nil {
		f.t.Fatal(err)
	}
	return *pkg, *rev
}

// A playbook's patch step is a patch job like any other: patch lists,
// maintenance windows and the one job at a time apply to it.
func TestPlaybookPatchStepFollowsPatchRules(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	patchStepPoll = 10 * time.Millisecond
	t.Cleanup(func() { patchStepPoll = 20 * time.Second })
	id := f.ids[0]
	target := store.AgentRecord{AgentID: id, OS: "linux", AgentVersion: "1.34.0"}
	f.exec(`UPDATE agents SET agent_version = '1.34.0' WHERE agent_id = $1`, id)
	var sent []proto.AgentCommand
	s.agentRequest = func(_ context.Context, _ string, payload []byte) ([]byte, error) {
		var c proto.AgentCommand
		if err := json.Unmarshal(payload, &c); err != nil {
			t.Error(err)
		}
		sent = append(sent, c)
		go func() { _ = f.st.FinishAgentAction(ctx, id, c.ActionID, "succeeded", "patched") }()
		return []byte(`{"ok":true}`), nil
	}
	step := playbookStep{Kind: "patch", TimeoutSeconds: 1}
	run := func(step playbookStep) (string, string) {
		return s.stepPatch(ctx, idgen.New("run-"), step, target, "test")
	}
	pending := func(names ...string) {
		var list []proto.PatchInfo
		for _, n := range names {
			list = append(list, proto.PatchInfo{Name: n, NewVersion: "2"})
		}
		putSnapshot(t, f.st, id, proto.SensorPatches, time.Now(), list)
	}

	pending("curl-1440", "kernel-1440")
	if status, detail := run(playbookStep{Kind: "patch", TimeoutSeconds: 30}); status != "succeeded" || len(sent) != 1 || sent[0].Selective {
		t.Fatalf("without lists: %s (%s), sent %+v", status, detail, sent)
	}

	list := store.PatchPolicy{ID: idgen.New("pp-"), Name: idgen.New("hold "), Kind: "block", Enabled: true, GroupIDs: []string{}, CreatedBy: "test", Rules: patchpolicy.Rules{NamePatterns: []string{"kernel-1440"}}}
	if err := f.st.UpsertPatchPolicy(ctx, list); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeletePatchPolicy(context.Background(), list.ID) })
	if status, detail := run(playbookStep{Kind: "patch", TimeoutSeconds: 30}); status != "succeeded" || len(sent) != 2 || !sent[1].Selective || !slices.Equal(sent[1].Patches, []string{"curl-1440"}) {
		t.Fatalf("with a block list: %s (%s), sent %+v", status, detail, sent[1:])
	}
	pending("kernel-1440")
	if status, detail := run(step); status != "skipped" || len(sent) != 2 || !strings.Contains(detail, "patch lists") {
		t.Fatalf("all blocked: %s (%s), sent %+v", status, detail, sent)
	}

	// One job at a time.
	pending("curl-1440", "kernel-1440")
	other := idgen.New("act-")
	if busy, err := f.st.ClaimPatchAction(ctx, store.AgentAction{ID: other, AgentID: id, Kind: "patch_apply", RequestedBy: "t"}, "started", ""); err != nil || busy != nil {
		t.Fatal(busy, err)
	}
	if status, detail := run(step); status != "failed" || len(sent) != 2 || !strings.Contains(detail, patchBusyPrefix) {
		t.Fatalf("busy: %s (%s), sent %+v", status, detail, sent)
	}
	_ = f.st.FinishAgentAction(ctx, id, other, "succeeded", "")

	// Outside its window the job waits, and is sent when that opens.
	f.closedWindow(id)
	s.invalidateWindowGate()
	status, detail := run(step)
	if status != "failed" || len(sent) != 2 || !strings.Contains(detail, "maintenance window") {
		t.Fatalf("window closed: %s (%s), sent %+v", status, detail, sent)
	}
	f.exec(`DELETE FROM maintenance_windows`)
	s.invalidateWindowGate()
	s.releaseWaitingPatches(ctx)
	if len(sent) != 3 || !slices.Equal(sent[2].Patches, []string{"curl-1440"}) {
		t.Errorf("after the window opened: %+v", sent)
	}
}

// Changing a playbook's steps from a script that does not mention its
// targets keeps them: left out, they meant every endpoint of every system.
func TestPlaybookSavedWithoutItsTargetsKeepsThem(t *testing.T) {
	f := newLeftOut(t)
	id, pkg := idgen.New("pb-"), f.commandPackage()
	t.Cleanup(func() { _ = f.st.DeletePlaybook(context.Background(), id) })
	post := func(who *store.User, more string) *httptest.ResponseRecorder {
		if p, _ := f.st.GetPlaybook(context.Background(), id); p == nil {
			return serveGated(f.s, "POST /api/playbooks", "POST", "/", `{"id":"`+id+`","name":"targets","steps":[{"kind":"package","package_id":"`+pkg+`"}]`+more+`}`, who, nil)
		}
		return serveGated(f.s, "PUT /api/playbooks/{id}", "PUT", "/", `{"name":"targets","steps":[{"kind":"package","package_id":"`+pkg+`"}]`+more+`}`, who, map[string]string{"id": id})
	}
	targets := func(want string) {
		t.Helper()
		p, err := f.st.GetPlaybook(context.Background(), id)
		if err != nil || p == nil {
			t.Fatal(p, err)
		}
		if got := p.OS + "/" + p.GroupID; got != want {
			t.Errorf("targets %q, want %q", got, want)
		}
	}
	for _, c := range []struct{ more, want string }{
		{``, "/"}, // a new one names none: every endpoint
		{`,"os":"linux","group_id":"` + f.group + `"`, "linux/" + f.group},
		{``, "linux/" + f.group},
		{`,"os":null,"group_id":null`, "linux/" + f.group},
		{`,"os":""`, "/" + f.group},
		{`,"os":"linux","group_id":""`, "linux/"},
		{`,"group_id":"` + f.group + `"`, "linux/" + f.group},
	} {
		if rec := post(f.admin, c.more); rec.Code != 200 {
			t.Fatalf("%s: %d %s", c.more, rec.Code, rec.Body)
		}
		targets(c.want)
	}

	// Somebody who manages only that group may go on editing it, scheduled.
	who, _ := f.person([]string{f.group}, auth.PermDeployManage, auth.PermFleetRead)
	f.exec(`UPDATE computer_groups SET member_ids = $2 WHERE id = $1`, f.group, f.ids[:1])
	f.s.invalidateAccess()
	if rec := post(who, `,"schedule_kind":"daily","time_of_day":"03:00"`); rec.Code != 200 {
		t.Errorf("an edit by the group's operator: %d %s", rec.Code, rec.Body)
	}
	if rec := post(who, `,"schedule_kind":"daily","time_of_day":"03:00","group_id":""`); rec.Code != 403 {
		t.Errorf("widened by the group's operator: %d", rec.Code)
	}
	targets("linux/" + f.group)

	// With its group deleted there is nothing to keep.
	if _, _, err := f.st.DeleteComputerGroupAndOrphans(context.Background(), f.group); err != nil {
		t.Fatal(err)
	}
	if rec := post(f.admin, ""); rec.Code != 400 || !strings.Contains(rec.Body.String(), "group was deleted") {
		t.Errorf("after its group was deleted: %d %s", rec.Code, rec.Body)
	}
	if p, err := f.st.GetPlaybook(context.Background(), id); err != nil || !p.GroupDeleted {
		t.Errorf("the playbook forgot that its group was deleted: %+v %v", p, err)
	}
	if rec := post(f.admin, `,"group_id":""`); rec.Code != 200 {
		t.Errorf("every endpoint, said so: %d %s", rec.Code, rec.Body)
	}
}

// The console saves an edit with POST and the ID in the body. That is still
// an edit: triggers that could not start the playbook any more stop it.
func TestQuarantineStepIsRefusedWhileATriggerNeedsThePlaybook(t *testing.T) {
	f := newLeftOut(t)
	ctx, id := context.Background(), idgen.New("pb-")
	if err := f.st.UpsertPlaybook(ctx, store.Playbook{ID: id, Name: "triggered", Steps: json.RawMessage(`[{"kind":"wait","wait_seconds":1}]`), Enabled: true, UpdatedBy: f.admin.Username}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeletePlaybook(context.Background(), id) })
	f.save("POST /api/playbook-triggers", "", `{"name":"`+idgen.New("t ")+`","playbook_id":"`+id+`","kind":"event","severity":"critical"`+`}`)
	for _, how := range []struct{ route, path string }{{"POST /api/playbooks", ""}, {"PUT /api/playbooks/{id}", id}} {
		method, _, _ := strings.Cut(how.route, " ")
		rec := serveGated(f.s, how.route, method, "/", `{"id":"`+id+`","name":"triggered","steps":[{"kind":"quarantine","operation":"quarantine"}]}`, f.admin, map[string]string{"id": how.path})
		if rec.Code != 400 || !strings.Contains(rec.Body.String(), "triggers first") {
			t.Errorf("%s: %d %s", how.route, rec.Code, rec.Body)
		}
	}
}

// No targets at all means every endpoint, so a list that names none must not
// be read as one.
func TestScheduleTargetsThatNameNobodyAreRefused(t *testing.T) {
	f := newLeftOut(t)
	id, pkg := idgen.New("sch-"), f.commandPackage()
	t.Cleanup(func() { _ = f.st.DeleteScheduledAction(context.Background(), id) })
	save := func(more string) *httptest.ResponseRecorder {
		if a, _ := f.st.GetScheduledAction(context.Background(), id); a == nil {
			return serveGated(f.s, "POST /api/schedules", "POST", "/", `{"id":"`+id+`","name":"targets","package_id":"`+pkg+`","operation":"install","kind":"daily","time_of_day":"03:00"`+more+`}`, f.admin, nil)
		}
		return serveGated(f.s, "PUT /api/schedules/{id}", "PUT", "/", `{"name":"targets","package_id":"`+pkg+`","operation":"install","kind":"daily","time_of_day":"03:00"`+more+`}`, f.admin, map[string]string{"id": id})
	}
	if rec := save(`,"agent_ids":["` + f.ids[0] + `"]`); rec.Code != 200 {
		t.Fatal(rec.Code, rec.Body)
	}
	for _, more := range []string{`,"agent_ids":[""]`, `,"group_ids":[" "]`, `,"agent_ids":["",""],"group_ids":[],"enabled":true`, `,"agent_ids":[null]`} {
		if rec := save(more); rec.Code != 400 {
			t.Errorf("%s: %d %s", more, rec.Code, rec.Body)
		}
		if a, err := f.st.GetScheduledAction(context.Background(), id); err != nil || len(a.AgentIDs) != 1 {
			t.Errorf("%s: the schedule now names %v (%v)", more, a.AgentIDs, err)
		}
	}
	// A blank beside a real one is still dropped, and empty lists still say
	// every endpoint.
	for _, more := range []string{`,"agent_ids":["` + f.ids[0] + `",""]`, `,"agent_ids":[""],"group_ids":["` + f.group + `"]`, `,"agent_ids":[],"group_ids":[]`} {
		if rec := save(more); rec.Code != 200 {
			t.Errorf("%s: %d %s", more, rec.Code, rec.Body)
		}
	}
}

// A command may be allowed longer than a playbook waits by default. The step
// must not give up on one the endpoint is still running.
func TestPackageStepWaitsAsLongAsItsCommandMay(t *testing.T) {
	for _, c := range []struct {
		step, command int
		want          time.Duration
	}{
		{0, 0, defaultPackageStepTimeout},
		{0, 600, defaultPackageStepTimeout},
		{0, 7200, 122 * time.Minute},
		{60, 7200, time.Minute}, // the step's own timeout is what was asked for
	} {
		if got := commandStepTimeout(playbookStep{TimeoutSeconds: c.step}, c.command); got != c.want {
			t.Errorf("step %d s, command %d s: waits %s, want %s", c.step, c.command, got, c.want)
		}
	}
}

// A step with a package that is a plain command follows maintenance windows
// like a deployment of that package.
func TestPlaybookCommandStepWaitsForItsWindow(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx, id := f.server(), context.Background(), f.ids[0]
	patchStepPoll = 10 * time.Millisecond
	t.Cleanup(func() { patchStepPoll = 20 * time.Second })
	if why := s.awaitDeployWindow(ctx, id, playbookStep{TimeoutSeconds: 1}); why != "" {
		t.Fatalf("without a window: %s", why)
	}
	f.closedWindowFor("deploy", id)
	s.invalidateWindowGate()
	pkg := store.SoftwarePackage{ID: idgen.New("sw-"), Kind: store.KindSoftware, Name: idgen.New("command "), Enabled: true,
		Commands: map[string]store.SoftwareOps{"linux": {Install: "true"}}, Source: "manual", CreatedBy: "test"}
	if _, err := f.st.UpsertSoftwarePackage(ctx, pkg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteSoftwarePackage(context.Background(), pkg.ID) })
	runID := idgen.New("run-")
	status, detail := s.stepPackage(ctx, runID, playbookStep{Kind: "package", PackageID: pkg.ID, TimeoutSeconds: 1}, store.AgentRecord{AgentID: id, OS: "linux"}, "test")
	if status != "failed" || !strings.Contains(detail, "maintenance window did not open") {
		t.Fatalf("window closed: %s (%s)", status, detail)
	}
	opened := make(chan string, 1)
	go func() { opened <- s.awaitDeployWindow(ctx, id, playbookStep{TimeoutSeconds: 30}) }()
	time.Sleep(100 * time.Millisecond)
	f.exec(`DELETE FROM maintenance_windows`)
	s.invalidateWindowGate()
	if why := <-opened; why != "" {
		t.Errorf("after the window opened: %s", why)
	}
}
