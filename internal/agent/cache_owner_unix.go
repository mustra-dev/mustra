//go:build unix

package agent

import (
	"os"
	"syscall"
)

// onlyOurs says that a folder is this account's, and no other can write to it.
func onlyOurs(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Geteuid()) && fi.Mode().Perm()&0o022 == 0
}
