package agent

import "golang.org/x/sys/unix"

// lowerThreadPriority puts the calling OS thread at nice 19 and the idle
// I/O class. On Linux both apply per thread, so the caller locks the
// goroutine to its thread first and lets the thread end with it.
func lowerThreadPriority() {
	tid := unix.Gettid()
	_ = unix.Setpriority(unix.PRIO_PROCESS, tid, 19)
	const ioprioWhoProcess, ioprioClassIdle, ioprioClassShift = 1, 3, 13
	_, _, _ = unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, uintptr(tid), ioprioClassIdle<<ioprioClassShift)
}
