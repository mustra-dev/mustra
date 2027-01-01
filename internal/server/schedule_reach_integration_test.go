package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// The gate read only a schedule's single endpoint, platform and site, so one
// for chosen endpoints or groups counted as the whole fleet: a role limited
// to those very endpoints could neither save nor run it.
func TestScheduleIsCheckedAgainstTheEndpointsItNames(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	mine := staticGroup(t, f.st, "mine", f.ids[0])
	other := staticGroup(t, f.st, "other", f.ids[1])
	local, _ := f.person([]string{mine}, auth.PermDeployManage, auth.PermFleetRead)
	pkg := f.commandPackage()
	body := func(extra map[string]any) string {
		m := map[string]any{"name": "nightly", "package_id": pkg, "operation": "install", "kind": "daily", "time_of_day": "03:00"}
		for k, v := range extra {
			m[k] = v
		}
		raw, _ := json.Marshal(m)
		return string(raw)
	}
	put := func(id, body string) (int, string) {
		rec := serveGated(s, "PUT /api/schedules/{id}", "PUT", "/", body, local, map[string]string{"id": id})
		return rec.Code, rec.Body.String()
	}
	saved := ""
	for _, c := range []struct {
		what  string
		extra map[string]any
		want  int
	}{
		{"their endpoint", map[string]any{"agent_ids": f.ids[:1]}, 200},
		{"their group", map[string]any{"group_ids": []string{mine}}, 200},
		{"their group on another platform", map[string]any{"group_ids": []string{mine}, "target_os": "windows"}, 200},
		{"an endpoint outside", map[string]any{"agent_ids": f.ids[1:2]}, 403},
		{"one of theirs and one outside", map[string]any{"agent_ids": f.ids[:2]}, 403},
		{"a group outside", map[string]any{"group_ids": []string{other}}, 403},
		{"their endpoint and a group outside", map[string]any{"agent_ids": f.ids[:1], "group_ids": []string{other}}, 403},
		{"everything", nil, 403},
		{"empty lists", map[string]any{"agent_ids": []string{}, "group_ids": []string{}}, 403},
		{"blank IDs", map[string]any{"agent_ids": []string{" "}}, 403},
	} {
		rec := serveGated(s, "POST /api/schedules", "POST", "/", body(c.extra), local, nil)
		if rec.Code != c.want {
			t.Errorf("%s: %d, want %d (%s)", c.what, rec.Code, c.want, rec.Body)
		}
		var out store.ScheduledAction
		if rec.Code == http.StatusOK && json.Unmarshal(rec.Body.Bytes(), &out) == nil {
			t.Cleanup(func() { _ = f.st.DeleteScheduledAction(ctx, out.ID) })
			if saved == "" {
				saved = out.ID
			}
		}
	}
	if saved == "" {
		t.Fatal("nothing saved")
	}
	// An update that says nothing about targets keeps them; one that empties
	// them asks for the fleet.
	if code, why := put(saved, body(nil)); code != http.StatusOK {
		t.Errorf("rename: %d %s", code, why)
	}
	if code, _ := put(saved, body(map[string]any{"agent_ids": []string{}, "group_ids": []string{}})); code != http.StatusForbidden {
		t.Errorf("widened to the fleet: %d", code)
	}
	if got, _ := f.st.GetScheduledAction(ctx, saved); got == nil || !slices.Equal(got.AgentIDs, f.ids[:1]) {
		t.Fatalf("after the edits: %+v", got)
	}
	run := func(id string) int {
		return serveGated(s, "POST /api/schedules/{id}/run", "POST", "/", "", local, map[string]string{"id": id}).Code
	}
	if code := run(saved); code != http.StatusOK {
		t.Errorf("running their own: %d", code)
	}
	// It is sent in the background, and would count for the next ones.
	reaches(t, "their own is sent", func() bool { return len(f.broker.counts()) == 1 })
	// A schedule whose group was deleted is nobody's, not everybody's; one
	// for a group outside stays out of reach.
	for group, sent := range map[string]bool{"cgrp-gone": false, other: false} {
		act, err := f.st.UpsertScheduledAction(ctx, store.ScheduledAction{ID: idgen.New("sch-"), Name: "stored", PackageID: pkg, Operation: "install",
			Kind: "daily", TimeOfDay: "03:00", GroupIDs: []string{group}, CreatedBy: f.author.Username})
		if err != nil {
			t.Fatal(err)
		}
		before := f.broker.counts()
		code := run(act.ID)
		if code == http.StatusOK || (len(f.broker.counts()) != len(before)) != sent {
			t.Errorf("group %s: %d, sent %v", group, code, f.broker.counts())
		}
		_ = f.st.DeleteScheduledAction(ctx, act.ID)
	}
}

// These saves keep the groups they are not told about, but were checked as if
// they had been given the whole fleet.
func TestSaveThatKeepsItsGroupsIsCheckedAgainstThem(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	mine := staticGroup(t, f.st, "mine", f.ids[0])
	local, _ := f.person([]string{mine}, auth.PermDeployManage, auth.PermPatchesManage, auth.PermFleetRead)
	for route, body := range map[string]string{
		"/api/maintenance-windows": `"start_time":"02:00","duration_minutes":60,"weekdays":[1]`,
		"/api/patch-policies":      `"kind":"block","rules":{}`,
		"/api/clients/profiles":    `"settings":{"log_level":"info"}`,
	} {
		name := `"name":"` + idgen.New("kept ") + `",`
		rec := serveGated(s, "POST "+route, "POST", "/", `{`+name+`"group_ids":["`+mine+`"],`+body+`}`, local, nil)
		var out struct {
			ID string `json:"id"`
		}
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.ID == "" {
			t.Errorf("%s: create %d %s", route, rec.Code, rec.Body)
			continue
		}
		pv := map[string]string{"id": out.ID}
		t.Cleanup(func() { serveGated(s, "DELETE "+route+"/{id}", "DELETE", "/", "", local, pv) })
		for extra, want := range map[string]int{"": 200, `"group_ids":null,`: 200, `"group_ids":[],`: 403} {
			if rec := serveGated(s, "PUT "+route+"/{id}", "PUT", "/", `{`+name+extra+body+`}`, local, pv); rec.Code != want {
				t.Errorf("%s with %q: %d, want %d (%s)", route, extra, rec.Code, want, rec.Body)
			}
		}
	}
}
