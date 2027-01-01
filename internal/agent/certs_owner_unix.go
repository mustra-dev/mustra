//go:build !windows

package agent

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// chownLike gives an open file st's owner. Not by its name: in a folder that
// somebody else can write to, that may lead elsewhere by now.
func chownLike(f *os.File, st fs.FileInfo) {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		_ = f.Chown(int(sys.Uid), int(sys.Gid))
	}
}

// withAccess adds nothing: st has the owner and mode, all there is to keep.
func withAccess(_ *os.File, st fs.FileInfo) fs.FileInfo { return st }

// accessLike does nothing: chownLike and the mode do it here.
func accessLike(*os.File, fs.FileInfo) error { return nil }

// behindLink is the file that writing to path should change. A certificate is
// often a link (certbot's live folder, /etc/ssl layouts), and replacing the
// link would leave the file other programs read as it was.
//
// A link is followed only when root, or whoever owns the file behind it, made
// it. Anybody else who can write to the folder could otherwise have the agent
// overwrite a file of their choosing; such a link is replaced.
func behindLink(path string) string {
	var owners []uint32
	at := path
	for range 40 { // as many as the system follows
		fi, err := os.Lstat(at)
		if err != nil {
			return path // leads nowhere
		}
		sys, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return path
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			if !fi.Mode().IsRegular() {
				return path
			}
			for _, uid := range owners {
				if uid != 0 && uid != sys.Uid {
					return path
				}
			}
			return at
		}
		owners = append(owners, sys.Uid)
		to, err := os.Readlink(at)
		if err != nil {
			return path
		}
		if !filepath.IsAbs(to) {
			// Not Join, which would take "x/.." out although x may be a link.
			to = filepath.Dir(at) + "/" + to
		}
		at = to
	}
	return path
}

// closeToOthers has nothing to do where the mode says who may read.
func closeToOthers(*os.File) error { return nil }
