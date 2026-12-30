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
	"github.com/mustra-dev/mustra/internal/swinventory"
)

// groupScoped are the records saved through forms with an Enabled choice and
// a list of computer groups.
type groupScoped struct {
	handler http.HandlerFunc
	path    string
	body    func(groupID string) map[string]any
	read    func(id string) (enabled bool, groupIDs []string)
	remove  func(id string)
}

func groupScopedRecords(t *testing.T, s *Server, st *store.Store) map[string]groupScoped {
	t.Helper()
	ctx := context.Background()
	must := func(err error, found bool) {
		t.Helper()
		if err != nil || !found {
			t.Fatalf("read back: found %v, %v", found, err)
		}
	}
	wl := store.Watchlist{ID: idgen.New("wl-"), Name: idgen.New("watch-"), Paths: []string{"/no/such/path"}, RegistryKeys: []string{}}
	if err := st.UpsertWatchlist(ctx, wl); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteWatchlist(context.Background(), wl.ID) })
	return map[string]groupScoped{
		"client profile": {s.handleSaveClientProfile, "/api/clients/profiles",
			func(g string) map[string]any { return map[string]any{"name": "saved", "group_ids": []string{g}} },
			func(id string) (bool, []string) {
				p, err := st.GetClientProfile(ctx, id)
				must(err, p != nil)
				return p.Enabled, p.GroupIDs
			}, func(id string) { _ = st.DeleteClientProfile(context.Background(), id) }},
		"patch list": {s.handleSavePatchPolicy, "/api/patch-policies",
			func(g string) map[string]any {
				return map[string]any{"name": "saved", "kind": "allow", "group_ids": []string{g}, "rules": map[string]any{"severities": []string{"security"}}}
			},
			func(id string) (bool, []string) {
				p, err := st.GetPatchPolicy(ctx, id)
				must(err, p != nil)
				return p.Enabled, p.GroupIDs
			}, func(id string) { _ = st.DeletePatchPolicy(context.Background(), id) }},
		"maintenance window": {s.handleSaveMaintenanceWindow, "/api/maintenance-windows",
			func(g string) map[string]any {
				return map[string]any{"name": "saved", "group_ids": []string{g}, "weekdays": []int{6}, "start_time": "02:00", "duration_minutes": 120}
			},
			func(id string) (bool, []string) {
				w, err := st.GetMaintenanceWindow(ctx, id)
				must(err, w != nil)
				return w.Enabled, w.GroupIDs
			}, func(id string) { _ = st.DeleteMaintenanceWindow(context.Background(), id) }},
		"application probe": {s.handleSavePatchProbe, "/api/patches/probes",
			func(g string) map[string]any {
				return map[string]any{"name": "saved", "kind": "http", "target": "http://localhost/", "group_ids": []string{g}}
			},
			func(id string) (bool, []string) {
				p, err := st.GetPatchProbe(ctx, id)
				must(err, p != nil)
				return p.Enabled, p.GroupIDs
			}, func(id string) { _ = st.DeletePatchProbe(context.Background(), id) }},
		"integrity monitor": {s.handleSaveIntegrityMonitor, "/api/integrity/monitors",
			func(g string) map[string]any {
				return map[string]any{"name": "saved", "watchlist_id": wl.ID, "group_ids": []string{g}}
			},
			func(id string) (bool, []string) {
				m, err := st.GetIntegrityMonitor(ctx, id)
				must(err, m != nil)
				return m.Enabled, m.GroupIDs
			}, func(id string) { _ = st.DeleteIntegrityMonitor(context.Background(), id) }},
		"integrity label": {s.handleSaveIntegrityLabel, "/api/integrity/labels",
			func(g string) map[string]any {
				return map[string]any{"name": idgen.New("saved-"), "expected": true, "criteria": map[string]any{"path_prefix": "/no/such/path", "group_ids": []string{g}}}
			},
			func(id string) (bool, []string) {
				l, err := st.GetIntegrityLabel(ctx, id)
				must(err, l != nil)
				var c labelCriteria
				must(json.Unmarshal(l.Criteria, &c), true)
				return l.Enabled, c.GroupIDs
			}, func(id string) { _ = st.DeleteIntegrityLabel(context.Background(), id) }},
	}
}

// Everything new was enabled, whatever the form said: a profile saved
// disabled was pushed to its endpoints at once.
func TestCreatedDisabledStaysDisabled(t *testing.T) {
	s, st := saveRouteServer(t)
	group := staticGroup(t, st, "enabled")
	for what, rec := range groupScopedRecords(t, s, st) {
		for _, c := range []struct {
			sent any
			want bool
		}{{false, false}, {true, true}, {nil, true}} {
			body := rec.body(group)
			if c.sent != nil {
				body["enabled"] = c.sent
			}
			raw, _ := json.Marshal(body)
			w := callSave(rec.handler, "POST", rec.path, "", string(raw))
			if w.Code != http.StatusOK {
				t.Fatalf("%s: %d %s", what, w.Code, w.Body)
			}
			id := idOf(t, w)
			t.Cleanup(func() { rec.remove(id) })
			if got, _ := rec.read(id); got != c.want {
				t.Errorf("%s created with enabled %v: enabled is %v", what, c.sent, got)
			}
		}
	}
}

func TestSignalCreatedDisabledStaysDisabled(t *testing.T) {
	s, st := saveRouteServer(t)
	for sent, want := range map[string]bool{`,"enabled":false`: false, `,"enabled":true`: true, ``: true} {
		w := callSave(s.handleSaveSignal, "POST", "/api/hunt/signals", "", `{"name":"saved","severity":"info","expression":"process.name contains \"no-such\""`+sent+`}`)
		if w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		id := idOf(t, w)
		t.Cleanup(func() { _, _ = st.DeleteSignal(context.Background(), id) })
		all, err := st.ListSignals(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(all, func(x store.Signal) bool { return x.ID == id })
		if i < 0 || all[i].Enabled != want {
			t.Errorf("created with %q: %+v", sent, all)
		}
	}
}

// A record that names a group deleted since could not be switched off or
// edited any more. The group may stay, and still no unknown one is added.
func TestRecordOfADeletedGroupCanStillBeSaved(t *testing.T) {
	s, st := saveRouteServer(t)
	ctx := context.Background()
	for what, rec := range groupScopedRecords(t, s, st) {
		if strings.HasPrefix(what, "integrity") {
			continue // these never checked their groups
		}
		gone := staticGroup(t, st, "gone")
		body := rec.body(gone)
		raw, _ := json.Marshal(body)
		w := callSave(rec.handler, "POST", rec.path, "", string(raw))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", what, w.Code, w.Body)
		}
		id := idOf(t, w)
		t.Cleanup(func() { rec.remove(id) })
		if _, _, err := st.DeleteComputerGroupAndOrphans(ctx, gone); err != nil {
			t.Fatal(err)
		}

		body["enabled"] = false
		raw, _ = json.Marshal(body)
		if w := callSave(rec.handler, "PUT", rec.path+"/"+id, id, string(raw)); w.Code != http.StatusOK {
			t.Errorf("%s of a deleted group cannot be switched off: %d %s", what, w.Code, w.Body)
		}
		if on, groups := rec.read(id); on || !slices.Equal(groups, []string{gone}) {
			t.Errorf("%s after switching it off: enabled %v, groups %v", what, on, groups)
		}
		body["group_ids"] = []string{gone, "cgrp-never-was"}
		raw, _ = json.Marshal(body)
		if w := callSave(rec.handler, "PUT", rec.path+"/"+id, id, string(raw)); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "cgrp-never-was") {
			t.Errorf("%s took an unknown group: %d %s", what, w.Code, w.Body)
		}
		if w := callSave(rec.handler, "POST", rec.path, "", string(raw)); w.Code != http.StatusBadRequest {
			t.Errorf("a new %s took a deleted group: %d", what, w.Code)
		}
	}
}

// The viewer's group filter added endpoints to a panel that has groups of its
// own instead of narrowing it.
func TestDashboardFilterNarrowsAPanelsOwnGroups(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	servers, laptops := staticGroup(t, st, "servers", ids[0], ids[1]), staticGroup(t, st, "laptops", ids[1], ids[2])
	count := func(panel, viewer []string) int {
		t.Helper()
		d := s.evaluatePanel(context.Background(), "", dashboardPanel{reportSection: reportSection{Source: "endpoints"}, Chart: "number", GroupIDs: panel}, viewer, 0)
		if d.Error != "" {
			t.Fatal(d.Error)
		}
		return d.Count
	}
	for _, c := range []struct {
		panel, viewer []string
		want          int
	}{
		{[]string{servers}, nil, 2},
		{nil, []string{laptops}, 2},
		{[]string{servers}, []string{laptops}, 1},
		{[]string{servers}, []string{servers, laptops}, 2},
		{[]string{"cgrp-deleted"}, []string{laptops}, 0},
	} {
		if got := count(c.panel, c.viewer); got != c.want {
			t.Errorf("panel %v seen with filter %v: %d endpoints, want %d", c.panel, c.viewer, got, c.want)
		}
	}
}

// A one-time schedule paused until after its time patched the moment it was
// switched on again.
func TestPausedOneTimePatchScheduleDoesNotRunLate(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
	sched := f.createPatchSchedule(s, who, map[string]any{"name": idgen.New("late-"), "target_agents": f.ids[:1], "kind": "once",
		"run_at": time.Now().UTC().Add(-time.Hour)})
	toggle := func(on string) (int, string) {
		rec := serveGated(s, "POST /api/patches/schedules/{id}/enabled", "POST", "/", `{"enabled":`+on+`}`, who, map[string]string{"id": sched.ID})
		return rec.Code, rec.Body.String()
	}
	if code, msg := toggle("false"); code != http.StatusNoContent {
		t.Fatalf("pause: %d %s", code, msg)
	}
	if code, msg := toggle("true"); code != http.StatusBadRequest || !strings.Contains(msg, "still to come") {
		t.Fatalf("switched on after its time: %d %s, want 400", code, msg)
	}
	if got := f.patchSchedule(sched.ID); got.Enabled || got.NextRunAt != nil {
		t.Fatalf("armed after its time: %+v", got)
	}
}

func TestPausedOneTimeScheduleNeedsATimeToCome(t *testing.T) {
	past, future := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	for _, c := range []struct {
		name                   string
		spent, paused, enabled bool
		at                     time.Time
		next, refused          bool
	}{
		{"new, for a time just gone", false, false, true, past, true, false},
		{"paused, switched on in time", false, true, true, future, true, false},
		{"paused, switched on too late", false, true, true, past, false, true},
		{"paused, edited and still paused", false, true, false, past, false, false},
		{"already run, switched on", true, true, true, past, false, true},
	} {
		next, err := onceNextRun(c.spent, c.paused, c.enabled, &c.at)
		if (next != nil) != c.next || (err != nil) != c.refused {
			t.Errorf("%s: next %v, error %v", c.name, next, err)
		}
	}
}

// A new question took the ID of the last one removed, and with it the answers
// people gave to that one.
func TestNewSurveyQuestionNeverTakesAnOldID(t *testing.T) {
	s, st := saveRouteServer(t)
	type q = proto.SurveyQuestion
	save := func(method, id string, qs ...q) store.Survey {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"name": "questions", "title": "How was it?", "questions": qs})
		w := callSave(s.handleUpsertSurvey, method, "/api/surveys/"+id, id, string(raw))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", method, w.Code, w.Body)
		}
		var sv store.Survey
		if err := json.Unmarshal(w.Body.Bytes(), &sv); err != nil {
			t.Fatal(err)
		}
		return sv
	}
	ask := func(text string) q { return q{Kind: proto.SurveyRating, Text: text} }
	sv := save("POST", "", ask("Speed?"), ask("Noise?"), ask("Heat?"))
	t.Cleanup(func() { _ = st.DeleteSurvey(context.Background(), sv.ID) })
	was := sv.Questions

	// The last one replaced, then the first one removed and another added.
	got := save("PUT", sv.ID, was[0], was[1], ask("Battery?")).Questions
	if got[0].ID != was[0].ID || got[1].ID != was[1].ID {
		t.Errorf("questions that stayed changed their ids: %+v", got)
	}
	if got[2].ID == "" || got[2].ID == was[2].ID {
		t.Errorf("the new question has the removed one's id %q", got[2].ID)
	}
	save("PUT", sv.ID, got[1], got[2], ask("Weight?"))

	// A client that sends no ids still means the questions it repeats.
	again := save("PUT", sv.ID, ask("Weight?"), ask("Noise?"), ask("Noise?")).Questions
	if again[1].ID != was[1].ID || again[2].ID == was[1].ID {
		t.Errorf("repeated without ids: %+v, want one with %s", again, was[1].ID)
	}
}

// Without the stored notes the Track form showed none, and saved none.
func TestInventoryCarriesTheNotesOfATrackedProduct(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	ctx := context.Background()
	key := swinventory.Key(idgen.New("notes "))
	if err := st.UpsertPresence(ctx, ids[0], time.Now(), []store.PresenceRow{{ProductKey: key, Name: key, OS: "linux", Version: "1"}}); err != nil {
		t.Fatal(err)
	}
	tr := store.TrackedProduct{ID: idgen.New("trk-"), ProductKey: key, Name: key, Executables: []string{}, Notes: "renews in May"}
	if err := st.UpsertTrackedProduct(ctx, tr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteTrackedProduct(context.Background(), tr.ID) })
	inv, err := s.buildSwinventory(ctx, 30)
	if err != nil {
		t.Fatal(err)
	}
	if p := inv.byKey[key]; p == nil || p.Notes != tr.Notes {
		t.Fatalf("product %+v, want the notes %q", p, tr.Notes)
	}
}
