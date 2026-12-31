package agent

import "golang.org/x/sys/unix"

// mountedNoExec says whether programs in dir cannot be run. A variable for
// the tests.
var mountedNoExec = func(dir string) bool {
	var st unix.Statfs_t
	return unix.Statfs(dir, &st) == nil && uint64(st.Flags)&unix.MS_NOEXEC != 0
}
