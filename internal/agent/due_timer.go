package agent

import "time"

// clockMark is a moment on both of the machine's clocks. The monotonic one
// stands still while a Linux or macOS machine sleeps; the wall clock may be
// set back. What either of them says has passed, has.
type clockMark struct{ mono, wall time.Time }

func markClock() clockMark {
	now := time.Now()
	return clockMark{mono: now, wall: now.Round(0)}
}

func (m clockMark) until(now clockMark) time.Duration {
	return max(now.mono.Sub(m.mono), now.wall.Sub(m.wall))
}

// dueTimerCheck is how often a dueTimer looks at the clocks, and so how long
// after waking up a machine starts what fell due while it slept.
const dueTimerCheck = 5 * time.Minute

// dueTimer is a timer for long waits that counts the time asleep. A
// time.Timer does not: what runs once a day ran every third day on a laptop
// that is open for eight hours.
type dueTimer struct {
	timer *time.Timer
	from  clockMark
	wait  time.Duration
}

func newDueTimer(wait time.Duration) *dueTimer {
	return &dueTimer{timer: time.NewTimer(min(wait, dueTimerCheck)), from: markClock(), wait: wait}
}

// Reset starts a wait from now.
func (d *dueTimer) Reset(wait time.Duration) {
	d.from, d.wait = markClock(), wait
	d.timer.Reset(min(wait, dueTimerCheck))
}

// Due says, when timer has fired, whether the wait is over, and looks again
// later if it is not.
func (d *dueTimer) Due() bool { return d.dueAt(markClock()) }

func (d *dueTimer) dueAt(now clockMark) bool {
	left := d.wait - d.from.until(now)
	if left <= 0 {
		return true
	}
	d.timer.Reset(min(left, dueTimerCheck))
	return false
}
