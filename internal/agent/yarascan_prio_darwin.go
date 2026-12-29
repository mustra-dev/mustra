package agent

import "golang.org/x/sys/unix"

// lowerThreadPriority puts the calling OS thread in macOS's background
// state, the per-thread form setpriority(2) documents: lowest scheduling
// priority, and disk I/O throttled as setiopolicy_np's IOPOL_THROTTLE does
// it. It goes through libSystem without cgo. The caller locks the goroutine
// to its thread and lets the thread end with it.
func lowerThreadPriority() {
	_ = unix.Setpriority(unix.PRIO_DARWIN_THREAD, 0, unix.PRIO_DARWIN_BG)
}
