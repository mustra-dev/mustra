package server

import (
	"context"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// person is an account with one role: these permissions, over the given
// computer groups (none for the whole fleet).
func (f *softwareRolloutFixture) person(groups []string, perms ...string) (*store.User, func(perms ...string)) {
	f.t.Helper()
	ctx := context.Background()
	u, err := f.st.CreateLocalUser(ctx, idgen.New("usr-"), idgen.New("sched-"), "", "schedule test")
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteUser(context.Background(), u.ID) })
	role, err := f.st.CreateRole(ctx, idgen.New("role-"), idgen.New("sched-role-"), "", perms, groups)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteRole(context.Background(), role.ID) })
	if err := f.st.AssignUserRole(ctx, u.ID, role.ID); err != nil {
		f.t.Fatal(err)
	}
	return u, func(perms ...string) {
		f.t.Helper()
		if _, err := f.st.UpdateRole(ctx, role.ID, role.Name, "", perms, groups); err != nil {
			f.t.Fatal(err)
		}
	}
}

func (f *softwareRolloutFixture) editPatchSchedule(s *Server, who *store.User, id string, body map[string]any) *httptest.ResponseRecorder {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	return serveGated(s, "PUT /api/patches/schedules/{id}", "PUT", "/api/patches/schedules/"+id, string(raw), who, map[string]string{"id": id})
}

func (f *softwareRolloutFixture) createPatchSchedule(s *Server, who *store.User, body map[string]any) store.PatchSchedule {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	rec := serveGated(s, "POST /api/patches/schedules", "POST", "/api/patches/schedules", string(raw), who, nil)
	var out store.PatchSchedule
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
		f.t.Fatalf("create schedule: %d %s", rec.Code, rec.Body)
	}
	f.t.Cleanup(func() { _ = f.st.DeletePatchSchedule(context.Background(), out.ID) })
	return out
}

func (f *softwareRolloutFixture) patchSchedule(id string) store.PatchSchedule {
	f.t.Helper()
	sched, err := f.st.GetPatchSchedule(context.Background(), id)
	if err != nil || sched == nil {
		f.t.Fatalf("read schedule: %v %v", sched, err)
	}
	return *sched
}

// makeDue brings a daily schedule's next firing forward to now, as time
// passing would.
func (f *softwareRolloutFixture) makeDue(id string) {
	f.t.Helper()
	past := time.Now().UTC().Add(-time.Minute)
	if err := f.st.SetPatchScheduleEnabled(context.Background(), id, true, &past); err != nil {
		f.t.Fatal(err)
	}
}

// fire runs the patch scheduler once with this schedule due.
func (f *softwareRolloutFixture) fire(s *Server, id string) {
	f.t.Helper()
	f.makeDue(id)
	s.runDuePatchSchedules(context.Background())
}

func (f *softwareRolloutFixture) auditRows(action, target string) []store.AuditEvent {
	f.t.Helper()
	evs, err := f.st.ListAuditEvents(context.Background(), action, "", "", 200)
	if err != nil {
		f.t.Fatal(err)
	}
	return slices.DeleteFunc(evs, func(e store.AuditEvent) bool { return e.Target != target })
}

// closedWindow covers the endpoints with a patch window that is not open.
func (f *softwareRolloutFixture) closedWindow(ids ...string) {
	f.t.Helper()
	f.closedWindowFor("patch", ids...)
}

func (f *softwareRolloutFixture) closedWindowFor(kind string, ids ...string) {
	f.t.Helper()
	ctx := context.Background()
	id := idgen.New("mw-")
	if err := f.st.UpsertMaintenanceWindow(ctx, store.MaintenanceWindow{ID: id, Name: id, Enabled: true,
		GroupIDs: []string{staticGroup(f.t, f.st, "window", ids...)}, Weekdays: []int{(int(time.Now().UTC().Weekday()) + 3) % 7},
		StartTime: "03:00", DurationMinutes: 60, Timezone: "UTC", AppliesTo: []string{kind}}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteMaintenanceWindow(context.Background(), id) })
}

// The body replaces the schedule and the editor becomes its author, while
// what an edit does not decide stays: the hold, the pause, the last run.
func TestEditPatchSchedule(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	alice, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead, auth.PermDeployOverride)
	bob, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
	plan := f.plan(store.Ring{Name: "all", Percent: 100})
	name := idgen.New("nightly-")
	base := map[string]any{"name": name, "target_agents": f.ids[:1], "kind": "daily", "time_of_day": "03:00"}
	sched := f.createPatchSchedule(s, alice, base)
	if sched.RestartMode != "" || sched.OverrideWindows {
		t.Fatalf("a schedule that asks for nothing restarts or overrides windows: %+v", sched)
	}

	// Due this minute and being woken for: a new name must not lose the run.
	f.makeDue(sched.ID)
	now := time.Now().UTC()
	if err := f.st.SetPatchScheduleWakeStarted(ctx, sched.ID, &now); err != nil {
		t.Fatal(err)
	}
	due := f.patchSchedule(sched.ID)
	base["name"] = name + " renamed"
	if rec := f.editPatchSchedule(s, bob, sched.ID, base); rec.Code != http.StatusOK {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	got := f.patchSchedule(sched.ID)
	if got.Name != name+" renamed" || got.CreatedBy != bob.Username || !got.NextRunAt.Equal(*due.NextRunAt) || got.WakeStartedAt == nil {
		t.Fatalf("after a rename: %+v", got)
	}

	// A new cadence is worked out from now, and everything else is replaced.
	later := map[string]any{"name": name, "target_agents": f.ids[1:], "kind": "weekly", "time_of_day": "04:30", "weekday": 2,
		"plan_id": plan, "restart_mode": "always", "restart_warn_minutes": 30}
	if rec := f.editPatchSchedule(s, bob, sched.ID, later); rec.Code != http.StatusOK {
		t.Fatalf("edit: %d %s", rec.Code, rec.Body)
	}
	got = f.patchSchedule(sched.ID)
	if !slices.Equal(got.TargetAgents, f.ids[1:]) || got.PlanID != plan || got.RestartMode != "always" || got.RestartWarnMinutes != 30 ||
		got.WakeStartedAt != nil || !got.Enabled || !got.NextRunAt.After(now) || got.NextRunAt.UTC().Weekday() != time.Tuesday || got.NextRunAt.UTC().Hour() != 4 || got.NextRunAt.Minute() != 30 {
		t.Fatalf("after an edit: %+v", got)
	}
	if rows := f.auditRows("patch_schedule.update", name); len(rows) != 1 || rows[0].Actor != bob.Username || !strings.Contains(rows[0].Detail, bob.Username) {
		t.Fatalf("audit: %+v", rows)
	}

	// Overriding windows needs the permission of whoever saves it, also when
	// the schedule already does.
	later["override_windows"] = true
	if rec := f.editPatchSchedule(s, alice, sched.ID, later); rec.Code != http.StatusOK {
		t.Fatalf("alice may override windows: %d %s", rec.Code, rec.Body)
	}
	if rec := f.editPatchSchedule(s, bob, sched.ID, later); rec.Code != http.StatusForbidden {
		t.Fatalf("bob kept an override he may not grant: %d", rec.Code)
	}
	if got = f.patchSchedule(sched.ID); got.CreatedBy != alice.Username {
		t.Fatalf("a refused edit changed the author to %s", got.CreatedBy)
	}

	// Paused stays paused.
	if err := f.st.SetPatchScheduleEnabled(ctx, sched.ID, false, nil); err != nil {
		t.Fatal(err)
	}
	plain := maps.Clone(base)
	plain["plan_id"], plain["restart_mode"], plain["override_windows"] = "", "", false
	if rec := f.editPatchSchedule(s, alice, sched.ID, plain); rec.Code != http.StatusOK {
		t.Fatalf("edit while paused: %d %s", rec.Code, rec.Body)
	}
	if got = f.patchSchedule(sched.ID); got.Enabled || got.NextRunAt != nil || got.OverrideWindows || got.RestartMode != "" || got.PlanID != "" {
		t.Fatalf("a paused schedule after an edit: %+v", got)
	}

	for body, want := range map[string]int{
		`{"name":"x","kind":"daily","time_of_day":"25:00"}`:                                                    http.StatusBadRequest,
		`{"name":"x","kind":"daily","time_of_day":"03:00","plan_id":"plan-gone"}`:                              http.StatusBadRequest,
		`{"name":"x","kind":"daily","time_of_day":"03:00","restart_mode":"sometimes"}`:                         http.StatusBadRequest,
		`{"name":"x","kind":"daily","time_of_day":"03:00","wake_minutes":15}`:                                  http.StatusForbidden,
		`{"name":"","kind":"daily","time_of_day":"03:00"}`:                                                     http.StatusBadRequest,
		`{"name":"x","kind":"once"}`:                                                                           http.StatusBadRequest,
		`{"name":"x","kind":"daily","time_of_day":"03:00","restart_mode":"always","restart_warn_minutes":999}`: http.StatusBadRequest,
	} {
		if rec := serveGated(s, "PUT /api/patches/schedules/{id}", "PUT", "/", body, bob, map[string]string{"id": sched.ID}); rec.Code != want {
			t.Errorf("%s: %d, want %d (%s)", body, rec.Code, want, rec.Body)
		}
	}
	if rec := f.editPatchSchedule(s, bob, "psched-gone", base); rec.Code != http.StatusNotFound {
		t.Errorf("unknown schedule: %d", rec.Code)
	}
}

// Somebody whose rights cover one endpoint can neither take over a schedule
// that patches others nor aim their own at them.
func TestEditPatchScheduleStaysInTheEditorsReach(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	admin, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
	local, _ := f.person([]string{staticGroup(t, f.st, "reach", f.ids[0])}, auth.PermPatchesManage, auth.PermFleetRead)
	reader, _ := f.person(nil, auth.PermFleetRead)
	body := func(ids ...string) map[string]any {
		return map[string]any{"name": idgen.New("reach-"), "target_agents": ids, "kind": "daily", "time_of_day": "03:00"}
	}
	wide := f.createPatchSchedule(s, admin, body(f.ids...))
	own := f.createPatchSchedule(s, local, body(f.ids[0]))

	for what, c := range map[string]struct {
		who  *store.User
		id   string
		body map[string]any
		want int
	}{
		"narrow somebody else's wide schedule": {local, wide.ID, body(f.ids[0]), http.StatusForbidden},
		"widen their own to another endpoint":  {local, own.ID, body(f.ids[:2]...), http.StatusForbidden},
		"widen their own to the fleet":         {local, own.ID, body(), http.StatusForbidden},
		"without patches.manage":               {reader, own.ID, body(f.ids[0]), http.StatusForbidden},
		"within their reach":                   {local, own.ID, body(f.ids[0]), http.StatusOK},
	} {
		if rec := f.editPatchSchedule(s, c.who, c.id, c.body); rec.Code != c.want {
			t.Errorf("%s: %d, want %d (%s)", what, rec.Code, c.want, rec.Body)
		}
	}
	if got := f.patchSchedule(wide.ID); got.CreatedBy != admin.Username || len(got.TargetAgents) != len(f.ids) {
		t.Errorf("the refused edit changed the schedule: %+v", got)
	}
	if got := f.patchSchedule(own.ID); !slices.Equal(got.TargetAgents, f.ids[:1]) {
		t.Errorf("own schedule now targets %v", got.TargetAgents)
	}
}

// A one-time schedule that has run is armed again only by a time to come.
func TestEditOneTimePatchScheduleThatHasRun(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
	at := time.Now().UTC().Add(-time.Hour).Truncate(time.Second)
	body := map[string]any{"name": idgen.New("once-"), "target_agents": f.ids[:1], "kind": "once", "run_at": at}
	sched := f.createPatchSchedule(s, who, body)
	if err := f.st.MarkPatchScheduleRun(ctx, sched.ID, sched.NextRunAt, time.Now().UTC(), nil); err != nil {
		t.Fatal(err)
	}
	if rec := f.editPatchSchedule(s, who, sched.ID, body); rec.Code != http.StatusBadRequest {
		t.Fatalf("saving it unchanged would run it again: %d %s", rec.Code, rec.Body)
	}
	next := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	body["run_at"] = next
	if rec := f.editPatchSchedule(s, who, sched.ID, body); rec.Code != http.StatusOK {
		t.Fatalf("new time: %d %s", rec.Code, rec.Body)
	}
	if got := f.patchSchedule(sched.ID); !got.Enabled || got.NextRunAt == nil || !got.NextRunAt.Equal(next) {
		t.Fatalf("not armed again: %+v", got)
	}
	// It ran once, but not at this time: pausing it is not the end of it.
	for _, on := range []string{"false", "true"} {
		if rec := serveGated(s, "POST /api/patches/schedules/{id}/enabled", "POST", "/", `{"enabled":`+on+`}`, who, map[string]string{"id": sched.ID}); rec.Code != http.StatusNoContent {
			t.Fatalf("enabled=%s: %d %s", on, rec.Code, rec.Body)
		}
	}
}

// A scheduled run restarts and overrides windows only when it was told to,
// at once and in rings, and only while its author may still override them.
func TestScheduledPatchRestartAndWindows(t *testing.T) {
	for _, rings := range []bool{false, true} {
		t.Run(map[bool]string{false: "all at once", true: "in rings"}[rings], func(t *testing.T) {
			f := newSoftwareRolloutFixture(t)
			s := f.server()
			f.closedWindow(f.ids...)
			author, setPerms := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead, auth.PermDeployOverride)
			schedule := func(agent string, extra map[string]any) string {
				body := map[string]any{"name": idgen.New("windows-"), "target_agents": []string{agent}, "kind": "daily", "time_of_day": "03:00"}
				if rings {
					body["plan_id"] = f.plan(store.Ring{Name: "all", Percent: 100})
				}
				for k, v := range extra {
					body[k] = v
				}
				return f.createPatchSchedule(s, author, body).ID
			}
			lastAction := func(agent string) store.AgentAction {
				t.Helper()
				acts, err := f.st.ListAgentActions(context.Background(), agent, 1)
				if err != nil || len(acts) != 1 {
					t.Fatalf("actions of %s: %v %v", agent, acts, err)
				}
				return acts[0]
			}

			// The defaults are what every schedule did before it could choose.
			plain := schedule(f.ids[0], nil)
			f.fire(s, plain)
			act := lastAction(f.ids[0])
			if mode, _, err := f.st.ActionRestart(context.Background(), act.ID); act.Status != "waiting" || mode != "" || err != nil {
				t.Fatalf("default firing: status %q restart %q %v", act.Status, mode, err)
			}

			f.fire(s, schedule(f.ids[1], map[string]any{"override_windows": true, "restart_mode": "if_required", "restart_warn_minutes": 20}))
			f.broker.mu.Lock()
			sent := slices.Clone(f.broker.sent[f.ids[1]])
			f.broker.mu.Unlock()
			if len(sent) != 1 || sent[0].Cmd != "apply_patches" || sent[0].RebootMode != "if_required" || sent[0].RebootWarnMinutes != 20 {
				t.Fatalf("override and restart: sent %+v, action %+v", sent, lastAction(f.ids[1]))
			}

			demoted := schedule(f.ids[2], map[string]any{"override_windows": true, "restart_mode": "always"})
			setPerms(auth.PermPatchesManage, auth.PermFleetRead)
			f.fire(s, demoted)
			act = lastAction(f.ids[2])
			if mode, _, _ := f.st.ActionRestart(context.Background(), act.ID); act.Status != "waiting" || mode != "always" {
				t.Fatalf("author without the permission: status %q restart %q", act.Status, mode)
			}
			if n := f.broker.counts()[f.ids[2]]; n != 0 {
				t.Fatalf("sent %d commands outside the window", n)
			}
		})
	}
}

// Editing a schedule leaves the rollout it started alone, and a schedule
// whose plan is taken off while that rollout is halted must not send the
// rest all at once.
func TestEditPatchScheduleWithAnOpenRollout(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
	body := map[string]any{"name": idgen.New("open-"), "target_agents": f.ids, "kind": "daily", "time_of_day": "03:00",
		"plan_id": f.plan(store.Ring{Name: "pilot", Percent: 34, WaitMinutes: 60}, store.Ring{Name: "rest", Percent: 100})}
	sched := f.createPatchSchedule(s, who, body)
	f.fire(s, sched.ID)
	before, err := f.st.OpenRingRollout(ctx, "patch", sched.ID)
	if err != nil || before == nil {
		t.Fatalf("no rollout: %v", err)
	}
	delete(body, "plan_id")
	body["target_agents"], body["restart_mode"] = f.ids[:1], "always"
	if rec := f.editPatchSchedule(s, who, sched.ID, body); rec.Code != http.StatusOK {
		t.Fatalf("edit: %d %s", rec.Code, rec.Body)
	}
	after := f.rollout(before.ID)
	if after.Status != before.Status || len(after.Rings) != 2 || string(after.Params) != string(before.Params) {
		t.Fatalf("the edit reached the open rollout: %+v", after)
	}
	sent := f.broker.counts()
	f.fire(s, sched.ID)
	if now := f.broker.counts(); now[f.ids[0]] != sent[f.ids[0]] || now[f.ids[1]] != sent[f.ids[1]] || now[f.ids[2]] != sent[f.ids[2]] {
		t.Fatalf("fired past an open rollout: %v then %v", sent, now)
	}
	if rows := f.auditRows("patch_schedule.skipped", sched.Name); len(rows) != 1 {
		t.Fatalf("skip not recorded: %+v", rows)
	}
}

// A run that was not staged holds its schedule after a failed health check,
// even if the schedule has been given a plan since; a held schedule stays
// held when it is edited.
func TestEditedPatchScheduleIsStillHeld(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
	body := map[string]any{"name": idgen.New("held-"), "target_agents": f.ids[:1], "kind": "daily", "time_of_day": "03:00"}
	sched := f.createPatchSchedule(s, who, body)
	runID := idgen.New("run-")
	if err := f.st.RecordPatchJobRun(ctx, store.PatchJobRun{ID: runID, ScheduleID: sched.ID, TriggeredBy: "scheduler"}); err != nil {
		t.Fatal(err)
	}
	body["plan_id"] = f.plan(store.Ring{Name: "all", Percent: 100})
	if rec := f.editPatchSchedule(s, who, sched.ID, body); rec.Code != http.StatusOK {
		t.Fatalf("edit: %d %s", rec.Code, rec.Body)
	}
	if name, err := f.st.HoldPatchSchedule(ctx, runID, "did not come back"); err != nil || name != sched.Name {
		t.Fatalf("not held: %q %v", name, err)
	}
	body["name"] = sched.Name + " again"
	if rec := f.editPatchSchedule(s, who, sched.ID, body); rec.Code != http.StatusOK {
		t.Fatalf("edit while held: %d %s", rec.Code, rec.Body)
	}
	if got := f.patchSchedule(sched.ID); got.HeldRunID != runID || got.HeldReason == "" {
		t.Fatalf("the edit released the hold: %+v", got)
	}
	f.fire(s, sched.ID)
	if n := f.broker.counts()[f.ids[0]]; n != 0 {
		t.Fatalf("a held schedule sent %d commands", n)
	}
}

// --- software schedules ------------------------------------------------------

func (f *softwareRolloutFixture) saveAction(s *Server, who *store.User, method, id string, body map[string]any) (store.ScheduledAction, *httptest.ResponseRecorder) {
	f.t.Helper()
	raw, _ := json.Marshal(body)
	pattern, pv := "POST /api/schedules", map[string]string(nil)
	if method == "PUT" {
		pattern, pv = "PUT /api/schedules/{id}", map[string]string{"id": id}
	}
	rec := serveGated(s, pattern, method, "/", string(raw), who, pv)
	var out store.ScheduledAction
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return out, rec
}

// fireAction runs the software scheduler once with this schedule due.
func (f *softwareRolloutFixture) fireAction(s *Server, id string) {
	f.t.Helper()
	ctx := context.Background()
	act, err := f.st.GetScheduledAction(ctx, id)
	if err != nil || act == nil {
		f.t.Fatalf("read schedule: %v", err)
	}
	past := time.Now().UTC().Add(-time.Minute)
	act.NextRunAt = &past
	if _, err := f.st.UpsertScheduledAction(ctx, *act); err != nil {
		f.t.Fatal(err)
	}
	s.runDueScheduledActions(ctx)
}

func (f *softwareRolloutFixture) openAction(id string) *store.RingRollout {
	f.t.Helper()
	r, err := f.st.OpenRingRollout(context.Background(), "software", id)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *softwareRolloutFixture) countRollouts(id string) int {
	f.t.Helper()
	list, err := f.st.ListRingRollouts(context.Background(), "software", id, 0)
	if err != nil {
		f.t.Fatal(err)
	}
	return len(list)
}

// A firing with a plan sends the first ring only; while that rollout is
// running or halted the next firing is skipped and says so; once it is
// ended the schedule fires again.
func TestSoftwareScheduleRollsOutInRings(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	pkg, _ := f.publishedPackage()
	name := idgen.New("rings-")
	act, rec := f.saveAction(s, f.author, "POST", "", map[string]any{"name": name, "package_id": pkg, "operation": "install",
		"agent_ids": f.ids, "kind": "daily", "time_of_day": "03:00", "enabled": true,
		"plan_id": f.plan(store.Ring{Name: "pilot", Percent: 34, SuccessRate: 100}, store.Ring{Name: "rest", Percent: 100})})
	if rec.Code != http.StatusOK || act.PlanID == "" {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteScheduledAction(context.Background(), act.ID) })

	f.fireAction(s, act.ID)
	r := f.openAction(act.ID)
	if r == nil || r.SourceName != name || r.CreatedBy != f.author.Username || len(r.Rings[0].AgentIDs) != 1 {
		t.Fatalf("the firing did not start a rollout for the schedule's author: %+v", r)
	}
	runID := softwareParams(r).RunID
	held := 0
	for _, j := range f.jobs(runID) {
		if j.Status == "held" {
			held++
		}
	}
	if held != 2 {
		t.Fatalf("%d endpoints held back, want 2", held)
	}

	f.fireAction(s, act.ID)
	f.finishJob(runID, r.Rings[0].AgentIDs[0], "failed")
	f.until(s, r.ID, "halted", halted)
	f.fireAction(s, act.ID)
	if n := f.countRollouts(act.ID); n != 1 {
		t.Fatalf("%d rollouts, want the one that is halted", n)
	}
	rows := f.auditRows("schedule.skipped", name)
	if len(rows) != 2 || !strings.Contains(rows[0].Detail, "resume or abort") {
		t.Fatalf("skips recorded: %+v", rows)
	}
	run := func() *httptest.ResponseRecorder {
		return serveGated(s, "POST /api/schedules/{id}/run", "POST", "/", "", f.author, map[string]string{"id": act.ID})
	}
	if rec := run(); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "halted") {
		t.Fatalf("run now past a halted rollout: %d %s", rec.Code, rec.Body)
	}

	// Without its plan the schedule would send the rest all at once.
	act.PlanID = ""
	raw, _ := json.Marshal(act)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	if _, rec := f.saveAction(s, f.author, "PUT", act.ID, body); rec.Code != http.StatusOK {
		t.Fatalf("take the plan off: %d %s", rec.Code, rec.Body)
	}
	if rec := run(); rec.Code != http.StatusBadRequest {
		t.Fatalf("fired all at once past a halted rollout: %d %s", rec.Code, rec.Body)
	}

	if code := f.act(s, "abort", r.ID); code != http.StatusOK {
		t.Fatalf("abort: %d", code)
	}
	body["plan_id"] = r.PlanID
	if _, rec := f.saveAction(s, f.author, "PUT", act.ID, body); rec.Code != http.StatusOK {
		t.Fatalf("put the plan back: %d %s", rec.Code, rec.Body)
	}
	f.fireAction(s, act.ID)
	if n := f.countRollouts(act.ID); n != 2 {
		t.Fatalf("%d rollouts after the first was aborted, want 2", n)
	}
}

// A command package keeps its $(parameters) unresolved in the rollout and
// its values sealed, and each ring still gets the schedule's value.
func TestSoftwareScheduleRollsOutACommandPackage(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	act, rec := f.saveAction(s, f.author, "POST", "", map[string]any{"name": idgen.New("command-"), "package_id": f.commandPackage(),
		"operation": "install", "agent_ids": f.ids, "kind": "daily", "time_of_day": "03:00", "enabled": true,
		"parameters": map[string]string{"key": "sekrit-1"},
		"plan_id":    f.plan(store.Ring{Name: "pilot", Percent: 34}, store.Ring{Name: "rest", Percent: 100})})
	if rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteScheduledAction(context.Background(), act.ID) })
	f.fireAction(s, act.ID)
	r := f.openAction(act.ID)
	if r == nil {
		t.Fatal("no rollout")
	}
	if raw, err := f.st.RingRolloutPayload(context.Background(), r.ID); err != nil || strings.Contains(string(raw), "sekrit-1") {
		t.Fatalf("payload holds the value in the clear, or cannot be read: %v", err)
	}
	f.until(s, r.ID, "completed", completed)
	for _, id := range f.ids {
		if n := f.broker.counts()[id]; n != 1 {
			t.Errorf("%s got %d commands, want 1", id, n)
		}
	}
	if strings.Count(f.broker.payloads(), "--key sekrit-1") != len(f.ids) {
		t.Errorf("sent %s", f.broker.payloads())
	}
}

// What a firing depends on can disappear: none of it may turn a staged
// schedule into one that reaches everything at once.
func TestSoftwareScheduleRefusesRatherThanWidens(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	pkg, _ := f.publishedPackage()
	author, setPerms := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
	plan := f.plan(store.Ring{Name: "all", Percent: 100})
	group := staticGroup(t, f.st, "target", f.ids...)
	save := func(extra map[string]any) store.ScheduledAction {
		t.Helper()
		body := map[string]any{"name": idgen.New("refuse-"), "package_id": pkg, "operation": "install",
			"kind": "daily", "time_of_day": "03:00", "enabled": true, "plan_id": plan}
		for k, v := range extra {
			body[k] = v
		}
		act, rec := f.saveAction(s, author, "POST", "", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("save: %d %s", rec.Code, rec.Body)
		}
		t.Cleanup(func() { _ = f.st.DeleteScheduledAction(context.Background(), act.ID) })
		return act
	}
	nothing := func(what string, act store.ScheduledAction) {
		t.Helper()
		if n := f.countRollouts(act.ID); n != 0 {
			t.Errorf("%s: %d rollouts", what, n)
		}
		jobs, err := f.st.ListDeployJobs(ctx, store.DeployJobFilter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, j := range jobs {
			if slices.Contains(f.ids, j.Job.AgentID) {
				t.Errorf("%s: a job was created for %s", what, j.Job.AgentID)
			}
		}
	}

	toGroup := save(map[string]any{"group_ids": []string{group}})
	picked := save(map[string]any{"agent_ids": f.ids})

	// The API refuses to delete a plan in use; the row can still go, with a
	// restored backup for one.
	rec := serveGated(s, "DELETE /api/deployment-plans/{id}", "DELETE", "/", "", author, map[string]string{"id": plan})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), picked.Name) {
		t.Errorf("deleting a plan a software schedule uses: %d %s", rec.Code, rec.Body)
	}

	if _, _, err := f.st.DeleteComputerGroupAndOrphans(ctx, group); err != nil {
		t.Fatal(err)
	}
	f.fireAction(s, toGroup.ID)
	nothing("deleted target group", toGroup)

	setPerms(auth.PermFleetRead)
	f.fireAction(s, picked.ID)
	nothing("author without deploy.manage", picked)
	setPerms(auth.PermDeployManage, auth.PermFleetRead)

	if err := f.st.DeleteDeploymentPlan(ctx, plan); err != nil {
		t.Fatal(err)
	}
	f.fireAction(s, picked.ID)
	nothing("deleted plan", picked)
	rows := f.auditRows("schedule.skipped", picked.Name)
	if len(rows) != 2 || !strings.Contains(rows[0].Detail, "plan no longer exists") || !strings.Contains(rows[1].Detail, auth.PermDeployManage) {
		t.Errorf("skips recorded: %+v", rows)
	}
	if _, rec := f.saveAction(s, author, "POST", "", map[string]any{"name": "x", "package_id": pkg, "kind": "daily", "plan_id": plan}); rec.Code != http.StatusBadRequest {
		t.Errorf("saved with a plan that does not exist: %d", rec.Code)
	}
}

// Whoever saves a software schedule is its author, whatever the body says.
func TestSavingASoftwareScheduleMakesYouItsAuthor(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	pkg, _ := f.publishedPackage()
	body := map[string]any{"name": idgen.New("author-"), "package_id": pkg, "agent_ids": f.ids, "kind": "daily", "created_by": "somebody"}
	act, rec := f.saveAction(s, f.author, "POST", "", body)
	if rec.Code != http.StatusOK || act.CreatedBy != f.author.Username {
		t.Fatalf("create: %d, author %q", rec.Code, act.CreatedBy)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteScheduledAction(context.Background(), act.ID) })
	other, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
	if act, rec = f.saveAction(s, other, "PUT", act.ID, body); rec.Code != http.StatusOK || act.CreatedBy != other.Username {
		t.Fatalf("edit: %d, author %q", rec.Code, act.CreatedBy)
	}
}
