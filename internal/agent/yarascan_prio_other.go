//go:build !linux && !windows && !darwin

package agent

// lowerThreadPriority does nothing here: the BSDs have no per-thread nice,
// and lowering the whole agent would slow its heartbeat and commands. The
// scan's own pacing (a pause after every file as long as the file took) is
// what keeps it gentle on these platforms.
func lowerThreadPriority() {}
