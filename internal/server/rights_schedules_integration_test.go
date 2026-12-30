package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestScheduleChangesNeedRightsOverItsEndpoints(t *testing.T) {
	f := newRightsFixture(t)
	const put, del = "PUT /api/schedules/{id}", "DELETE /api/schedules/{id}"
	pkg := idgen.New("sw-")
	_, err := f.st.UpsertSoftwarePackage(f.ctx, store.SoftwarePackage{ID: pkg, Kind: store.KindSoftware, Name: pkg, Enabled: true,
		Commands: map[string]store.SoftwareOps{"linux": {Install: "true"}}, Source: "manual", CreatedBy: "test"})
	f.must(err)
	f.after(func(ctx context.Context) { _ = f.st.DeleteSoftwarePackage(ctx, pkg) })
	schedule := func(act store.ScheduledAction) string {
		act.ID, act.Name, act.PackageID, act.Operation = idgen.New("sch-"), "rights", pkg, "install"
		act.Kind, act.TimeOfDay, act.Enabled, act.CreatedBy = "daily", "03:00", true, f.requester.Username
		_, err := f.st.UpsertScheduledAction(f.ctx, act)
		f.must(err)
		f.after(func(ctx context.Context) { _ = f.st.DeleteScheduledAction(ctx, act.ID) })
		return act.ID
	}
	body := `{"name":"mine","package_id":"` + pkg + `","kind":"daily","time_of_day":"04:00","target_agent":"` + f.mine + `"}`
	for what, act := range map[string]store.ScheduledAction{
		"one endpoint": {TargetAgent: f.other}, "a group": {GroupIDs: []string{f.bothGroup}}, "the fleet": {}, "an OS": {TargetOS: "linux"},
	} {
		id := schedule(act)
		f.refused(what, put, body, "id", id)
		f.refused(what, "POST /api/schedules", `{"id":"`+id+`",`+body[1:])
		f.refused(what, del, "", "id", id)
		if got, err := f.st.GetScheduledAction(f.ctx, id); err != nil || got == nil || got.Name != "rights" {
			t.Errorf("%s: the schedule is now %+v (%v)", what, got, err)
		}
	}
	// One picked out of a broader target reaches only what was picked.
	id := schedule(store.ScheduledAction{TargetOS: "linux", AgentIDs: []string{f.mine}})
	f.allowed("edit my own", put, body, "id", id)
	f.allowed("delete my own", del, "", "id", id)
}

func TestPlaybookChangesNeedRightsOverWhatItRunsOn(t *testing.T) {
	f := newRightsFixture(t)
	const put, del = "PUT /api/playbooks/{id}", "DELETE /api/playbooks/{id}"
	const putTrigger, delTrigger = "PUT /api/playbook-triggers/{id}", "DELETE /api/playbook-triggers/{id}"
	playbook := func(group, schedule string) string {
		pb := store.Playbook{ID: idgen.New("pb-"), Name: "rights", GroupID: group, Enabled: true, Steps: json.RawMessage(`[{"kind":"wait","name":"Wait","minutes":1,"seconds":60,"wait_seconds":60}]`),
			ScheduleKind: schedule, TimeOfDay: "03:00", UpdatedBy: f.requester.Username}
		f.must(f.st.UpsertPlaybook(f.ctx, pb, nil))
		f.after(func(ctx context.Context) { _ = f.st.DeletePlaybook(ctx, pb.ID) })
		return pb.ID
	}
	trigger := func(playbookID string) string {
		tr, err := f.st.CreatePlaybookTrigger(f.ctx, store.PlaybookTrigger{ID: idgen.New("pbt-"), PlaybookID: playbookID, Kind: store.TriggerEvent,
			Enabled: true, MinIntervalSeconds: 3600, CreatedBy: f.requester.Username})
		f.must(err)
		return tr.ID
	}
	body := `{"name":"mine","group_id":"` + f.mineGroup + `","steps":[{"kind":"wait","name":"Wait","minutes":1,"seconds":60,"wait_seconds":60}]}`
	own := playbook(f.mineGroup, "daily")
	toOwn := `{"playbook_id":"` + own + `","kind":"event","enabled":true}`

	scheduled, triggered := playbook(f.bothGroup, "daily"), playbook(f.bothGroup, "")
	theirTrigger := trigger(triggered)
	f.refused("point their trigger at my playbook", putTrigger, toOwn, "id", theirTrigger)
	f.refused("delete their trigger", delTrigger, "", "id", theirTrigger)
	if tr, err := f.st.GetPlaybookTrigger(f.ctx, theirTrigger); err != nil || tr == nil || tr.PlaybookID != triggered {
		t.Errorf("their trigger is now %+v (%v)", tr, err)
	}
	for what, id := range map[string]string{"scheduled": scheduled, "triggered": triggered} {
		f.refused(what, put, body, "id", id)
		f.refused(what, "POST /api/playbooks", `{"id":"`+id+`",`+body[1:])
		f.refused(what, del, "", "id", id)
	}

	mineTrigger := trigger(own)
	byTrigger := playbook(f.mineGroup, "")
	trigger(byTrigger)
	f.refused("widen my triggered playbook", "POST /api/playbooks", `{"id":"`+byTrigger+`",`+strings.Replace(body, f.mineGroup, f.bothGroup, 1)[1:])
	f.allowed("edit my trigger", putTrigger, toOwn, "id", mineTrigger)
	f.allowed("delete my trigger", delTrigger, "", "id", mineTrigger)
	f.allowed("edit my playbook", put, body, "id", own)
	f.allowed("delete my playbook", del, "", "id", own)
	// One that only people run is checked when somebody runs it.
	byHand := playbook(f.bothGroup, "")
	f.allowed("edit one run by hand", put, body, "id", byHand)
}
