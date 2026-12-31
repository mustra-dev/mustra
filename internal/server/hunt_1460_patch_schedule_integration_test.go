package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Nobody watches a schedule. One whose rollout cannot start is tried again
// every minute, and somebody is told: once for each time it was due.
func TestPatchScheduleThatCannotStartItsRolloutSaysSo(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
	sched := f.createPatchSchedule(s, who, map[string]any{"name": idgen.New("stuck-"), "target_agents": f.ids[:1], "kind": "daily", "time_of_day": "03:00",
		"plan_id": f.plan(store.Ring{Name: "Everybody", Percent: 100})})
	mdmTestExec(t, `CREATE OR REPLACE FUNCTION test_refuse_rollout() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION 'no space left' USING ERRCODE = '53100'; END $$`)
	mdmTestExec(t, `CREATE TRIGGER test_refuse_rollout BEFORE INSERT ON ring_rollouts FOR EACH ROW
WHEN (NEW.source_id = '`+sched.ID+`') EXECUTE FUNCTION test_refuse_rollout()`)
	drop := func() { mdmTestExec(t, `DROP TRIGGER IF EXISTS test_refuse_rollout ON ring_rollouts`) }
	t.Cleanup(drop)

	f.fire(s, sched.ID)
	s.runDuePatchSchedules(context.Background())
	s.runDuePatchSchedules(context.Background())
	told := f.notified(sched.Name)
	if len(told) != 1 || !strings.Contains(told[0].Body, "no space left") || told[0].Severity != "warning" {
		t.Fatalf("told %+v, want one warning with the reason", told)
	}
	if rows := f.auditRows("patch_schedule.start_failed", sched.Name); len(rows) != 1 {
		t.Errorf("%d audit rows, want 1", len(rows))
	}
	if got := f.patchSchedule(sched.ID); !got.Enabled || got.LastRunAt != nil || got.NextRunAt == nil || got.NextRunAt.After(time.Now()) {
		t.Errorf("it must stay due, to be tried again: %+v", got)
	}
	// Due another day, it is news again.
	f.fire(s, sched.ID)
	if told = f.notified(sched.Name); len(told) != 2 {
		t.Errorf("told %d times after it was due again, want 2", len(told))
	}

	drop()
	s.runDuePatchSchedules(context.Background())
	if open, err := f.st.OpenRingRollout(context.Background(), "patch", sched.ID); err != nil || open == nil {
		t.Fatalf("not started once it could be: %+v %v", open, err)
	}
	if got := f.patchSchedule(sched.ID); got.LastRunAt == nil || !got.NextRunAt.After(time.Now()) {
		t.Errorf("after it started: %+v", got)
	}
}

// A schedule paused because its author is gone patches nothing from then on.
func TestPatchSchedulePausedForItsAuthorSaysSo(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
	sched := f.createPatchSchedule(s, who, map[string]any{"name": idgen.New("orphan-"), "target_agents": f.ids[:1], "kind": "daily", "time_of_day": "03:00"})
	if _, err := f.st.SetUserActive(context.Background(), who.ID, false); err != nil {
		t.Fatal(err)
	}
	f.fire(s, sched.ID)
	s.runDuePatchSchedules(context.Background())
	if f.patchSchedule(sched.ID).Enabled {
		t.Fatal("it was not paused")
	}
	if told := f.notified(sched.Name); len(told) != 1 || !strings.Contains(told[0].Body, who.Username) {
		t.Errorf("told %+v, want one notification that names the author", told)
	}
}

// A one-time schedule has no next time to reach the endpoints it missed.
func TestOneTimePatchScheduleThatReachesNobodySaysSo(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
	mdmTestExec(t, `UPDATE agents SET last_heartbeat = now() - interval '2 days' WHERE agent_id = '`+f.ids[0]+`'`)
	for kind, want := range map[string]int{"once": 1, "daily": 0} {
		body := map[string]any{"name": idgen.New(kind + "-"), "target_agents": f.ids[:1], "kind": kind, "time_of_day": "03:00"}
		if kind == "once" {
			delete(body, "time_of_day")
			body["run_at"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		}
		sched := f.createPatchSchedule(s, who, body)
		f.fire(s, sched.ID)
		if told := f.notified(sched.Name); len(told) != want {
			t.Errorf("%s: told %+v, want %d", kind, told, want)
		}
		if got := f.patchSchedule(sched.ID); got.Enabled != (kind != "once") {
			t.Errorf("%s: enabled %v", kind, got.Enabled)
		}
	}
}
