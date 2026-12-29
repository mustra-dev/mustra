package agent

import (
	"strings"

	"golang.org/x/sys/unix"
)

// renameNoReplace moves a file and fails with EEXIST if the name is taken.
func renameNoReplace(fromDir int, from string, toDir int, to string) error {
	err := unix.Renameat2(fromDir, from, toDir, to, unix.RENAME_NOREPLACE)
	if err == unix.EINVAL || err == unix.ENOSYS {
		return linkNoReplace(fromDir, from, toDir, to)
	}
	return err
}

// keepRevealAttr: what users and programs note on a file, its access list and
// its SELinux label. Capabilities stay behind like the setuid bit does: a file
// somebody found worth taking away does not come back with extra rights.
func keepRevealAttr(name string) bool {
	return strings.HasPrefix(name, "user.") || name == "system.posix_acl_access" || name == "security.selinux"
}
