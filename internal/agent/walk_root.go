package agent

import (
	"io/fs"
	"os"
	"path/filepath"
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
