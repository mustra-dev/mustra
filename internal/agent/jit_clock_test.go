package agent

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The server's hour was up before it began on an endpoint whose clock is
// ahead, and lasted hours longer on one that is behind.
func TestJITDeadlineFollowsTheServersClock(t *testing.T) {
	for name, off := range map[string]time.Duration{"right": 0, "a little ahead": 30 * time.Second, "a little behind": -30 * time.Second, "hours ahead": 5 * time.Hour, "hours behind": -5 * time.Hour} {
		installFakeJIT(t)
		a := jitTestAgent(t)
		now := time.Now()
		sent := now.Add(-off)
		_, err := a.jitCreate(context.Background(), proto.JITAccountJob{Username: "mustra-aaaaaa", Password: "p", SentAt: sent, ExpiresAt: sent.Add(time.Hour)})
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		recs, _ := a.store.listJIT()
		if left := recs[0].ExpiresAt.Sub(now); left > time.Hour+time.Second || left < 58*time.Minute {
			t.Errorf("%s: the account lives %s, want an hour", name, left)
		}
	}
	installFakeJIT(t)
	sent := time.Now().Add(-5 * time.Hour)
	if _, err := jitTestAgent(t).jitCreate(context.Background(), proto.JITAccountJob{Username: "mustra-aaaaaa", Password: "p", SentAt: sent, ExpiresAt: sent.Add(-time.Minute)}); err == nil {
		t.Error("an account that had expired when it was sent was created")
	}
}

// Setting a clock back that was ahead does not lengthen an account's life,
// with the agent running or restarted in between.
func TestJITDeadlineWhenTheClockIsSetBack(t *testing.T) {
	for _, restarted := range []bool{false, true} {
		f := installFakeJIT(t)
		a := jitTestAgent(t)
		start := time.Now()
		if _, err := a.jitCreate(context.Background(), proto.JITAccountJob{Username: "mustra-aaaaaa", Password: "p", ExpiresAt: start.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		a.sweepJIT(context.Background(), start.Add(10*time.Minute))
		corrected := start.Add(-5 * time.Hour).Round(0) // as read after the correction
		if restarted {
			a.jitSwept = time.Time{}
		}
		a.sweepJIT(context.Background(), corrected)
		if !f.accounts["mustra-aaaaaa"] {
			t.Fatal("removed early")
		}
		a.sweepJIT(context.Background(), corrected.Add(51*time.Minute))
		if f.accounts["mustra-aaaaaa"] {
			t.Errorf("restarted %v: the account outlived its hour", restarted)
		}
	}
}
