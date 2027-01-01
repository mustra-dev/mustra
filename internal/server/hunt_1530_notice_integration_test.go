package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// notified is how many of the endpoints were shown an end-user notification.

func (f *softwareRolloutFixture) noticed() int {
	f.broker.mu.Lock()
	defer f.broker.mu.Unlock()
	n := 0
	for _, cmds := range f.broker.sent {
		if slices.ContainsFunc(cmds, func(c proto.AgentCommand) bool { return c.Cmd == "notify_user" }) {
			n++
		}
	}
	return n
}

func (f *softwareRolloutFixture) noticedBecomes(want int) {
	f.t.Helper()
	for range 100 {
		if f.noticed() >= want {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := f.noticed(); got != want {
		f.t.Errorf("%d endpoints were shown the notice, want %d", got, want)
	}
}

// "This is about to be installed" went to every endpoint when the rollout

// began, days before the later rings had their turn.

func TestRolloutNoticeGoesOutWithItsRing(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	pkg, _ := f.published("install")
	plan := f.plan(store.Ring{Name: "first", GroupID: staticGroup(t, f.st, "first", f.ids[0]), WaitMinutes: 60}, store.Ring{Name: "rest", Percent: 100})
	rec := serveGated(s, "POST /api/deploy/run", "POST", "/api/deploy/run", `{"package_id":"`+pkg.ID+`","operation":"install","agent_ids":["`+strings.Join(f.ids, `","`)+`"],"plan_id":"`+plan+`","notify_message_id":"`+f.message()+`"}`, f.author, nil)
	var out deployRunResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.RolloutID == "" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	f.noticedBecomes(1)
	f.finishJob(out.RunID, f.ids[0], "succeeded")
	f.until(s, out.RolloutID, "soaking", func(r *store.RingRollout) bool { return r.Rings[0].State == "soaking" })
	f.noticedBecomes(1)
	f.endSoak(out.RolloutID)
	f.until(s, out.RolloutID, "the second ring", func(r *store.RingRollout) bool { return r.Rings[1].State == "running" })
	f.noticedBecomes(3)
}

// A schedule with a plan takes the same path for both kinds of package.

func TestScheduledRolloutNoticeGoesOutWithItsRing(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	pkg, _ := f.published("install")
	for i, id := range []string{pkg.ID, f.commandPackage()} {
		plan := f.plan(store.Ring{Name: "first", GroupID: staticGroup(t, f.st, "first", f.ids[i]), WaitMinutes: 60}, store.Ring{Name: "rest", Percent: 100})
		act := store.ScheduledAction{ID: idgen.New("sch-"), Name: "nightly", PackageID: id, Operation: "install", AgentIDs: f.ids,
			CreatedBy: f.author.Username, NotifyMessageID: f.message(), PlanID: plan}
		if _, _, err := s.fireScheduledAction(context.Background(), act, f.author.Username); err != nil {
			t.Fatal(err)
		}
		f.noticedBecomes(i + 1)
	}
}

// The endpoint takes the job, but its answer is lost. Cancelling that job said

// "Cancelled before dispatch", with the installation running.

// The endpoint goes on with a draft's test after the draft is deleted. Its

// results were retried, then logged as coming from the wrong endpoint.

// Two renewals within the grace period leave two old credentials to remove.

// A laptop that was off when its certificate was due, or when somebody

// approved the renewal, waited twelve hours after it was back, and then for

// another approval.

// The same wait for a credential that is pushed to an endpoint.
