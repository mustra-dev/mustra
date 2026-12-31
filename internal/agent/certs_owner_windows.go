//go:build windows

package agent

import (
	"io/fs"
	"os"
)

// chownLike keeps nothing on Windows: a new file inherits its folder's ACL.
func chownLike(*os.File, fs.FileInfo) {}

// behindLink follows no link on Windows, where who made one is not checked.
func behindLink(path string) string { return path }
