//go:build !windows && !linux && !darwin

package agent

import "strings"

// renameNoReplace moves a file and fails with EEXIST if the name is taken.
// There is no single call for that here.
func renameNoReplace(fromDir int, from string, toDir int, to string) error {
	return linkNoReplace(fromDir, from, toDir, to)
}

func keepRevealAttr(name string) bool { return strings.HasPrefix(name, "user.") }
