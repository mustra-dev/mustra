package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func (f *softwareRolloutFixture) notified(body string) []store.Notification {
	f.t.Helper()
	list, _, err := f.st.ListNotifications(context.Background(), f.author.ID, 200)
	if err != nil {
		f.t.Fatal(err)
	}
	return slices.DeleteFunc(list, func(n store.Notification) bool { return !strings.Contains(n.Title+n.Body, body) })
}

// playbookBy is a daily playbook of one wait step, due now, saved by author.
func (f *softwareRolloutFixture) playbookBy(author, group, steps string) store.Playbook {
	f.t.Helper()
	ctx := context.Background()
	pb := store.Playbook{ID: idgen.New("pb-"), Name: idgen.New("unattended "), Steps: json.RawMessage(steps), GroupID: group,
		Enabled: true, ScheduleKind: "daily", TimeOfDay: "03:00", CreatedBy: author, UpdatedBy: author}
	past := time.Now().UTC().Add(-time.Minute)
	if err := f.st.UpsertPlaybook(ctx, pb, &past); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeletePlaybook(context.Background(), pb.ID) })
	return pb
}

// Nobody watches a schedule or a trigger, so a playbook that could not start
// has to say so somewhere people look.
func TestUnattendedPlaybookThatCannotStartNotifies(t *testing.T) {
	const wait = `[{"kind":"wait","seconds":1}]`
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	who, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
	empty := staticGroup(t, f.st, "empty")

	gone := f.playbookBy("nobody-"+idgen.New(""), "", wait)
	broken := f.playbookBy(who.Username, "", `[]`)
	quarantine := f.playbookBy(who.Username, "", `[{"kind":"quarantine","operation":"quarantine"}]`)
	idle := f.playbookBy(who.Username, empty, wait)
	busy := f.playbookBy(who.Username, "", wait)
	if !s.runs.claim(playbookClaim(busy.ID)) {
		t.Fatal("claim")
	}
	s.runDuePlaybooks(ctx)
	for what, c := range map[string]struct {
		pb   store.Playbook
		want int
	}{
		"its author is gone":         {gone, 1},
		"no steps":                   {broken, 1},
		"quarantines on a schedule":  {quarantine, 1},
		"nothing online matches":     {idle, 0},
		"still going from last time": {busy, 0},
	} {
		got := f.notified(c.pb.Name)
		if len(got) != c.want {
			t.Errorf("scheduled, %s: %d notifications, want %d: %+v", what, len(got), c.want, got)
		}
		for _, n := range got {
			if n.Source != playbooksSource || n.Severity != "warning" {
				t.Errorf("%s: %+v", what, n)
			}
		}
	}
	// Nothing online is not somebody being refused.
	if rows := f.auditRows("playbooks.denied", idle.Name); len(rows) != 0 {
		t.Errorf("a playbook with nothing online was audited as denied: %+v", rows)
	}

	s.startTriggeredPlaybook(ctx, store.PlaybookTrigger{ID: "t", PlaybookID: gone.ID, Kind: store.TriggerWebhook, CreatedBy: who.Username}, "test")
	s.startTriggeredPlaybook(ctx, store.PlaybookTrigger{ID: "t", PlaybookID: idle.ID, Kind: store.TriggerWebhook, CreatedBy: who.Username}, "test")
	if got := f.notified(gone.Name); len(got) != 2 {
		t.Errorf("triggered: %d notifications, want one more: %+v", len(got), got)
	}
	if got := f.notified(idle.Name); len(got) != 0 {
		t.Errorf("triggered with nothing online: %+v", got)
	}
}
