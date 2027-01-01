package agent

import (
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// later is a mark taken after awake on the monotonic clock and wall on the
// wall clock.
func later(m clockMark, awake, wall time.Duration) clockMark {
	return clockMark{mono: m.mono.Add(awake), wall: m.wall.Add(wall)}
}

// On a laptop that is open for eight hours a day, a daily sensor ran every
// third day: the clock that timed it stood still while the machine slept.
func TestACustomSensorCountsTheTimeAsleep(t *testing.T) {
	const day = 24 * time.Hour
	def := proto.CustomSensorDef{Sensor: "custom_x", Revision: "1", IntervalSeconds: int(day / time.Second)}
	at := markClock()
	run := customSensorRun{at: at, revision: "1"}
	for _, c := range []struct {
		name        string
		awake, wall time.Duration
		want        bool
	}{
		{"awake for a day", day, day, true},
		{"slept most of it", 8 * time.Hour, day, true},
		{"not a day yet", 8 * time.Hour, 23 * time.Hour, false},
		{"clock set back a month", day, -30 * day, true},
		{"clock set back, not a day yet", time.Hour, -30 * day, false},
	} {
		if got := run.due(def, later(at, c.awake, c.wall)); got != c.want {
			t.Errorf("%s: due = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestADueTimerCountsTheTimeAsleep(t *testing.T) {
	d := newDueTimer(24 * time.Hour)
	defer d.timer.Stop()
	if d.Due() {
		t.Fatal("due at once")
	}
	if d.dueAt(later(d.from, 8*time.Hour, 23*time.Hour)) {
		t.Error("due an hour early")
	}
	if !d.dueAt(later(d.from, 8*time.Hour, 24*time.Hour)) {
		t.Error("the time asleep was not counted")
	}
	if !d.dueAt(later(d.from, 24*time.Hour, -time.Hour)) {
		t.Error("a clock set back put it off")
	}
	d.Reset(time.Millisecond)
	select {
	case <-d.timer.C:
	case <-time.After(5 * time.Second):
		t.Fatal("a short wait did not end")
	}
	if !d.Due() {
		t.Error("not due after its wait")
	}
}
