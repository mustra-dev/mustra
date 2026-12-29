package agent

import "golang.org/x/sys/unix"

// revealKeepsTimes: a local file system whose kernel driver keeps change times.
// Not tmpfs, which does not note a write through a memory map that is already
// open, and not overlayfs, which may lie on one.
func revealKeepsTimes(st *unix.Statfs_t) bool {
	switch int64(st.Type) {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.F2FS_SUPER_MAGIC,
		0x2fc12fc1 /* ZFS */, 0xca451a4e /* bcachefs */ :
		return true
	}
	return false
}
