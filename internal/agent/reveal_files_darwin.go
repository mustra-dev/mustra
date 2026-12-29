package agent

import (
	"strings"

	"golang.org/x/sys/unix"
)

// renameNoReplace moves a file and fails with EEXIST if the name is taken.
func renameNoReplace(fromDir int, from string, toDir int, to string) error {
	err := unix.RenameatxNp(fromDir, from, toDir, to, unix.RENAME_EXCL)
	if err == unix.ENOTSUP || err == unix.EINVAL {
		return linkNoReplace(fromDir, from, toDir, to)
	}
	return err
}

// keepRevealAttr: all of them, the mark of a downloaded file included, but for
// those only the system can set. Access lists are not among them on macOS.
func keepRevealAttr(name string) bool {
	return name != "com.apple.provenance" && name != "com.apple.macl" && name != "com.apple.rootless" && !strings.HasPrefix(name, "com.apple.system.")
}
