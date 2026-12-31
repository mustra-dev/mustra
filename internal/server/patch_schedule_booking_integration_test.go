package server

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

// A server that stops while it sends a patch schedule's run starts again with
// the schedule still due if the firing was not booked first, and sends the
// whole run again.
func TestPatchScheduleIsBookedBeforeItIsSent(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	who, _ := f.person(nil, auth.PermPatchesManage, auth.PermFleetRead)
	sched := f.createPatchSchedule(s, who, map[string]any{"name": idgen.New("booked-"), "target_agents": f.ids[:1], "kind": "daily", "time_of_day": "03:00"})
	var due []bool
	f.broker.received = func() {
		now, err := f.st.GetPatchSchedule(context.Background(), sched.ID)
		due = append(due, err != nil || now == nil || now.NextRunAt == nil || !now.NextRunAt.After(time.Now()))
	}
	f.fire(s, sched.ID)
	if len(due) == 0 || slices.Contains(due, true) {
		t.Fatalf("still due while its run was sent: %v", due)
	}
	if got := f.patchSchedule(sched.ID); !got.Enabled || got.LastRunAt == nil {
		t.Fatalf("after firing: %+v", got)
	}
}
