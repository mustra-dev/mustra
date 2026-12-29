package agent

import (
	"bytes"
	"context"
	"runtime"
	"runtime/pprof"
	"time"
)

// maxStopStacks bounds the goroutine stacks logged by releaseStoreOnSlowStop.
const maxStopStacks = 32 << 10

// stopGrace is how long the agent's loops have to end after a stop is asked
// for, before the database is closed without them. It has to be over before
// the service manager loses patience: launchd kills after 20 seconds at most.
func stopGrace() time.Duration {
	if runtime.GOOS == "darwin" {
		return 8 * time.Second
	}
	return 30 * time.Second
}

// releaseStoreOnSlowStop closes the store when the agent was asked to stop
// (stop is done) and has not finished within grace. finished, closed by the
// caller, ends the watch.
//
// Normally the store closes last, after every loop that uses it. A loop held
// up in a system call that never returns would keep it open for good, and on
// macOS such a process can survive even SIGKILL: launchd gives up on it and
// starts the next agent, which then cannot open the database the old one still
// has locked, and neither can the previous build after a rollback. A loop that
// does come back gets "database not open" from its next write, and what it
// was doing is picked up at the next start as after a kill.
func (a *Agent) releaseStoreOnSlowStop(stop context.Context, finished <-chan struct{}, grace time.Duration) {
	select {
	case <-finished:
		return
	case <-stop.Done():
	}
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-finished:
		return
	case <-timer.C:
	}
	// Closed before anything is logged: writing the log can block too.
	// Close waits for a transaction in progress, so it is the last resort
	// and not a promise.
	err := a.store.Close()
	a.logger.Warn("still stopping; closed the database so that the next start can open it",
		"after", grace, "loops_running", a.running.Load(), "error", err)
	var stacks bytes.Buffer
	if p := pprof.Lookup("goroutine"); p != nil {
		_ = p.WriteTo(&stacks, 1)
	}
	if stacks.Len() > maxStopStacks {
		stacks.Truncate(maxStopStacks)
	}
	a.logger.Warn("what the agent was still doing", "goroutines", stacks.String())
}
