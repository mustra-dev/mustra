//go:build !windows && !linux

package agent

import "golang.org/x/sys/unix"

// revealKeepsTimes: a local file system whose kernel driver keeps change times.
func revealKeepsTimes(st *unix.Statfs_t) bool {
	switch unix.ByteSliceToString(st.Fstypename[:]) {
	case "apfs", "hfs", "ufs", "zfs":
		return true
	}
	return false
}
