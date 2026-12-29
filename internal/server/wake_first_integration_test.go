package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// sleeping puts the fixture's endpoints on one network and the given ones
// to sleep.
func (f *softwareRolloutFixture) sleeping(asleep ...string) {
	f.t.Helper()
	ctx := context.Background()
	subnet := time.Now().UnixNano() / 1000
	for i, id := range f.ids {
		raw, _ := json.Marshal([]proto.NetworkInterfaceInfo{{Name: "eth0", Up: true,
			MAC:       fmt.Sprintf("3c:52:82:%02x:%02x:%02x", subnet&255, (subnet>>8)&255, i),
			Addresses: []string{fmt.Sprintf("10.%d.%d.%d/24", subnet&255, (subnet>>8)&255, i+10)}}})
		if err := f.st.UpsertSensorData(ctx, id, string(proto.SensorNetwork), time.Now(), raw); err != nil {
			f.t.Fatal(err)
		}
	}
	// A heartbeat never moves the clock back, so this goes around the store.
	db, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = db.Close(ctx) }()
	if _, err := db.Exec(ctx, `UPDATE agents SET last_heartbeat = now() - interval '3 hours' WHERE agent_id = ANY($1)`, asleep); err != nil {
		f.t.Fatal(err)
	}
}

// wakesAndRest counts the wake packets asked for, and every other command.
func (b *commandBroker) wakesAndRest() (wakes, rest int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, cmds := range b.sent {
		for _, c := range cmds {
			if c.Wake != nil {
				wakes++
			} else {
				rest++
			}
		}
	}
	return wakes, rest
}

func (f *softwareRolloutFixture) wantSent(when string, wakes bool, rest int) {
	f.t.Helper()
	w, r := f.broker.wakesAndRest()
	if (w > 0) != wakes || r != rest {
		f.t.Fatalf("%s: %d wake commands (want some: %v), %d others (want %d)", when, w, wakes, r, rest)
	}
}

func (f *softwareRolloutFixture) action(id string) store.ScheduledAction {
	f.t.Helper()
	a, err := f.st.GetScheduledAction(context.Background(), id)
	if err != nil || a == nil {
		f.t.Fatalf("read schedule: %v", err)
	}
	return *a
}

// reaches waits for commands that a firing sends in the background.
func reaches(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("never happened: %s", what)
		}
	}
}

// A software schedule wakes its sleeping targets at its due time, stays due
// through the wait, whatever is renamed meanwhile, then deploys once to
// everybody who is online by then.
func TestSoftwareScheduleWakesFirst(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	who, perms := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
	body := map[string]any{"name": idgen.New("wake-"), "package_id": f.commandPackage(), "operation": "install", "agent_ids": f.ids,
		"kind": "daily", "time_of_day": "03:00", "enabled": true, "wake_minutes": 15}
	if _, rec := f.saveAction(s, who, "POST", "", body); rec.Code != http.StatusForbidden {
		t.Fatalf("waking without endpoints.wake: %d %s", rec.Code, rec.Body)
	}
	perms(auth.PermDeployManage, auth.PermFleetRead, auth.PermEndpointsWake)
	s = f.server()
	body["wake_minutes"] = 61
	if _, rec := f.saveAction(s, who, "POST", "", body); rec.Code != http.StatusBadRequest {
		t.Fatalf("61 minutes: %d %s", rec.Code, rec.Body)
	}
	body["wake_minutes"] = 15
	act, rec := f.saveAction(s, who, "POST", "", body)
	if rec.Code != 200 || act.WakeMinutes != 15 {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	t.Cleanup(func() { _ = f.st.DeleteScheduledAction(context.Background(), act.ID) })
	f.sleeping(f.ids[2])

	f.fireAction(s, act.ID)
	f.wantSent("at the due time", true, 0)
	held := f.action(act.ID)
	if held.WakeStartedAt == nil || held.NextRunAt == nil || held.NextRunAt.After(time.Now()) || held.LastRunAt != nil {
		t.Fatalf("not waiting: %+v", held)
	}
	wakes, _ := f.broker.wakesAndRest()

	// A restart and a rename during the wait change nothing about it.
	s = f.server()
	body["name"] = body["name"].(string) + " renamed"
	if _, rec := f.saveAction(s, who, "PUT", act.ID, body); rec.Code != 200 {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	if got := f.action(act.ID); got.WakeStartedAt == nil || !got.NextRunAt.Equal(*held.NextRunAt) {
		t.Fatalf("the rename lost the firing: %+v", got)
	}
	s.runDueScheduledActions(ctx)
	if again, rest := f.broker.wakesAndRest(); again != wakes || rest != 0 {
		t.Fatalf("during the wait: %d wakes (had %d), %d others", again, wakes, rest)
	}

	// The wait is over and the machine is up.
	over := time.Now().UTC().Add(-16 * time.Minute)
	due := over.Add(-time.Second)
	setWakeColumns(t, "scheduled_actions", act.ID, due, over)
	if err := f.st.RecordHeartbeat(ctx, f.ids[2], time.Now()); err != nil {
		t.Fatal(err)
	}
	s.runDueScheduledActions(ctx)
	reaches(t, "all three get the command", func() bool { _, rest := f.broker.wakesAndRest(); return rest == 3 })
	s.runDueScheduledActions(ctx)
	f.wantSent("after the run", true, 3)
	if got := f.action(act.ID); got.WakeStartedAt != nil || got.LastRunAt == nil || got.NextRunAt == nil || !got.NextRunAt.After(time.Now()) {
		t.Fatalf("not booked: %+v", got)
	}
}

// setWakeColumns makes a firing's wait look older than it is.
func setWakeColumns(t *testing.T, table, id string, due, started time.Time) {
	t.Helper()
	ctx := context.Background()
	db, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(ctx) }()
	if _, err := db.Exec(ctx, `UPDATE `+pgx.Identifier{table}.Sanitize()+` SET next_run_at = $2, wake_started_at = $3 WHERE id = $1`, id, due, started); err != nil {
		t.Fatal(err)
	}
}

// Firings that will not run wake nobody: the group is gone, the last
// rollout is still open or halted, or the author lost the permission. The
// last one still runs, on what is online.
func TestSoftwareScheduleWakesNobodyWhenItWillNotRun(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	who, perms := f.person(nil, auth.PermDeployManage, auth.PermFleetRead, auth.PermEndpointsWake)
	f.sleeping(f.ids[2])
	save := func(extra map[string]any) store.ScheduledAction {
		t.Helper()
		body := map[string]any{"name": idgen.New("nowake-"), "package_id": f.commandPackage(), "operation": "install",
			"kind": "daily", "time_of_day": "03:00", "enabled": true, "wake_minutes": 10}
		for k, v := range extra {
			body[k] = v
		}
		act, rec := f.saveAction(s, who, "POST", "", body)
		if rec.Code != 200 {
			t.Fatalf("save: %d %s", rec.Code, rec.Body)
		}
		t.Cleanup(func() { _ = f.st.DeleteScheduledAction(context.Background(), act.ID) })
		return act
	}

	wakeMinutes := func(id string, n int) {
		t.Helper()
		act := f.action(id)
		act.WakeMinutes = n
		if _, err := f.st.UpsertScheduledAction(ctx, act); err != nil {
			t.Fatal(err)
		}
	}

	group := staticGroup(t, f.st, "wake", f.ids...)
	orphan := save(map[string]any{"group_ids": []string{group}})
	if _, _, err := f.st.DeleteComputerGroupAndOrphans(ctx, group); err != nil {
		t.Fatal(err)
	}
	f.fireAction(s, orphan.ID)
	f.wantSent("with its group deleted", false, 0)

	pilot := staticGroup(t, f.st, "pilot", f.ids[0])
	planned := save(map[string]any{"agent_ids": f.ids, "plan_id": f.plan(store.Ring{Name: "Pilot", GroupID: pilot, SuccessRate: 100, WaitMinutes: 60},
		store.Ring{Name: "Rest", Percent: 100, SuccessRate: 100})})
	wakeMinutes(planned.ID, 0)
	f.fireAction(s, planned.ID)
	open := f.openAction(planned.ID)
	if open == nil {
		t.Fatal("no rollout started")
	}
	wakeMinutes(planned.ID, 10)
	f.until(s, open.ID, "the pilot soaking", ringState(0, "soaking"))
	f.fireAction(s, planned.ID)
	f.wantSent("with its rollout open", false, 1)
	if n := f.countRollouts(planned.ID); n != 1 {
		t.Fatalf("%d rollouts, want the one still open", n)
	}
	if got := f.action(planned.ID); got.WakeStartedAt != nil || !got.NextRunAt.After(time.Now()) {
		t.Fatalf("the skipped firing was not booked: %+v", got)
	}

	plain := save(map[string]any{"agent_ids": f.ids})
	perms(auth.PermDeployManage, auth.PermFleetRead)
	s = f.server()
	f.fireAction(s, plain.ID)
	reaches(t, "the two online ones get the command", func() bool { _, rest := f.broker.wakesAndRest(); return rest == 3 })
	f.wantSent("with an author who may no longer wake", false, 3)
}

// The same for a scheduled playbook.
func TestPlaybookWakesFirst(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	who, perms := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
	group := staticGroup(t, f.st, "wakebook", f.ids...)
	body := map[string]any{"name": idgen.New("pbwake-"), "group_id": group, "enabled": true, "schedule_kind": "daily", "time_of_day": "03:00",
		"wake_minutes": 15, "steps": []map[string]any{{"kind": "wait", "name": "Wait", "wait_seconds": 1}}}
	save := func(method, id string) (store.Playbook, int) {
		t.Helper()
		raw, _ := json.Marshal(body)
		pattern, pv := "POST /api/playbooks", map[string]string(nil)
		if method == "PUT" {
			pattern, pv = "PUT /api/playbooks/{id}", map[string]string{"id": id}
		}
		rec := serveGated(s, pattern, method, "/", string(raw), who, pv)
		var out playbookResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if out.Playbook == nil {
			return store.Playbook{}, rec.Code
		}
		return *out.Playbook, rec.Code
	}
	if _, code := save("POST", ""); code != http.StatusForbidden {
		t.Fatalf("waking without endpoints.wake: %d", code)
	}
	perms(auth.PermDeployManage, auth.PermFleetRead, auth.PermEndpointsWake)
	s = f.server()
	pb, code := save("POST", "")
	if code != 200 || pb.WakeMinutes != 15 {
		t.Fatalf("save: %d %+v", code, pb)
	}
	t.Cleanup(func() { _ = f.st.DeletePlaybook(context.Background(), pb.ID) })
	f.sleeping(f.ids[2])
	read := func() store.Playbook {
		t.Helper()
		got, err := f.st.GetPlaybook(ctx, pb.ID)
		if err != nil || got == nil {
			t.Fatalf("read playbook: %v", err)
		}
		return *got
	}
	runs := func() (n int) {
		t.Helper()
		list, err := f.st.ListPlaybookRuns(ctx, 200)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range list {
			if r.PlaybookID == pb.ID {
				n++
			}
		}
		return n
	}

	due := time.Now().UTC().Add(-time.Minute)
	setWakeColumns(t, "playbooks", pb.ID, due, due.Add(-24*time.Hour)) // yesterday's mark is not today's wait
	s.runDuePlaybooks(ctx)
	f.wantSent("at the due time", true, 0)
	if got := read(); got.WakeStartedAt == nil || got.WakeStartedAt.Before(due) || got.NextRunAt.After(time.Now()) || runs() != 0 {
		t.Fatalf("not waiting: %+v, %d runs", got, runs())
	}
	body["name"] = body["name"].(string) + " renamed"
	if _, code := save("PUT", pb.ID); code != 200 {
		t.Fatalf("rename: %d", code)
	}
	if got := read(); got.WakeStartedAt == nil || got.NextRunAt.After(time.Now()) {
		t.Fatalf("the rename lost the firing: %+v", got)
	}

	over := time.Now().UTC().Add(-16 * time.Minute)
	setWakeColumns(t, "playbooks", pb.ID, over.Add(-time.Second), over)
	s.runDuePlaybooks(ctx)
	s.runDuePlaybooks(ctx)
	if got := read(); got.WakeStartedAt != nil || !got.NextRunAt.After(time.Now()) || runs() != 1 {
		t.Fatalf("after the wait: %+v, %d runs", got, runs())
	}

	// Its group deleted, it wakes and runs on nobody.
	before, _ := f.broker.wakesAndRest()
	if _, _, err := f.st.DeleteComputerGroupAndOrphans(ctx, group); err != nil {
		t.Fatal(err)
	}
	setWakeColumns(t, "playbooks", pb.ID, due, due.Add(-24*time.Hour))
	s.runDuePlaybooks(ctx)
	if after, _ := f.broker.wakesAndRest(); after != before || runs() != 1 {
		t.Fatalf("with its group deleted: %d wakes (had %d), %d runs", after, before, runs())
	}
}

// A patch schedule whose last rollout is still open skips its firing, so it
// wakes nobody for it; without one it does wake.
func TestPatchScheduleWakesNobodyForASkippedFiring(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead, auth.PermEndpointsWake)
	f.sleeping(f.ids[2])
	sched := f.createPatchSchedule(s, who, map[string]any{"name": idgen.New("wake-"), "target_agents": f.ids,
		"kind": "daily", "time_of_day": "03:00", "enabled": true, "wake_minutes": 10})
	due := time.Now().UTC().Add(-time.Second)
	sched.NextRunAt = &due
	ro, err := f.st.CreateRingRollout(ctx, store.RingRollout{ID: idgen.New("rro-"), Kind: "patch", SourceID: sched.ID, SourceName: sched.Name,
		Status: "halted", Rings: []store.RolloutRing{}, Params: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if s.patchScheduleWaking(ctx, sched) {
		t.Fatal("held for a wake although the firing will be skipped")
	}
	f.wantSent("with a halted rollout", false, 0)
	db, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close(ctx) }()
	if _, err := db.Exec(ctx, `UPDATE ring_rollouts SET status = 'aborted' WHERE id = $1`, ro.ID); err != nil {
		t.Fatal(err)
	}
	if !s.patchScheduleWaking(ctx, sched) {
		t.Fatal("not waking although nothing is open")
	}
	f.wantSent("with the rollout aborted", true, 0)
}
