package agent

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// throughLink is the root to give filepath.WalkDir for a folder somebody named.
// WalkDir follows no link, not even the root: /etc on a Mac, or a /home or
// /srv that was moved to another disk, would be one entry and nothing in it,
// and the search would call it clean. With a separator at its end the link is
// followed; the paths below still start with the name that was given. Links
// further down stay unfollowed.
func throughLink(root string) string {
	fi, err := os.Lstat(root)
	if err != nil || fi.Mode()&(fs.ModeSymlink|fs.ModeIrregular) == 0 { // a Windows junction is irregular
		return root
	}
	if to, err := os.Stat(root); err != nil || !to.IsDir() {
		return root
	}
	return filepath.Clean(root) + string(filepath.Separator)
}

// watchedFolder is throughLink for integrity monitoring, which looks at a
// folder all the time, and reports whether root is a link it follows. Not to
// the system's own filesystems: whoever owns a watched folder can point it
// there, and reading a file such as /proc/kmsg never ends.
func watchedFolder(root string) (string, bool) {
	to := throughLink(root)
	if to == root {
		return root, false
	}
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return root, false
	}
	if onSystemFS(resolved) {
		return root, false
	}
	return to, true
}

// onSystemFS reports a path on one of the system's own filesystems.
func onSystemFS(resolved string) bool {
	for _, sys := range []string{"/proc", "/sys", "/dev"} {
		if resolved == sys || strings.HasPrefix(resolved, sys+"/") {
			return true
		}
	}
	return false
}
