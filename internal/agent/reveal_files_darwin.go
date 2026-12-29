package agent

import "golang.org/x/sys/unix"

// renameNoReplace moves a file and fails with EEXIST if the name is taken.
func renameNoReplace(fromDir int, from string, toDir int, to string) error {
	err := unix.RenameatxNp(fromDir, from, toDir, to, unix.RENAME_EXCL)
	if err == unix.ENOTSUP || err == unix.EINVAL {
		return linkNoReplace(fromDir, from, toDir, to)
	}
	return err
}
