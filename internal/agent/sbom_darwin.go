//go:build darwin

package agent

import (
	"strings"

	"golang.org/x/sys/unix"
)

// sbomDefaultRoots: where software is installed on a Mac. /System is the
// sealed system volume and holds none of the ecosystems scanned here.
func sbomDefaultRoots() []string {
	return []string{"/Applications", "/Library", "/usr/local", "/opt", "/Users"}
}

// sbomDefaultExcludes: caches, mail and photo libraries and the like
// inside each home's Library, which are large and hold no software.
func sbomDefaultExcludes() []string {
	return []string{"/Library/Caches", "/Library/Logs", "/Users/*/Library/Caches", "/Users/*/Library/Mail",
		"/Users/*/Library/Photos", "/Users/*/Library/Containers/com.apple.*", "/Users/*/Library/Metadata",
		"/Users/*/Pictures", "/Users/*/Movies", "/Users/*/Music"}
}

// sbomManagedBy marks what macOS itself installed. Homebrew and the like
// are not the OS, and their components are matched like any other.
func sbomManagedBy(p string) string {
	if strings.HasPrefix(p, "/System/") || (strings.HasPrefix(p, "/usr/") && !strings.HasPrefix(p, "/usr/local/")) {
		return "os"
	}
	return ""
}

var sbomSkipFSTypes = map[string]bool{
	"nfs": true, "smbfs": true, "afpfs": true, "webdav": true, "cifs": true, "ftp": true, "autofs": true,
	"devfs": true, "fdesc": true, "macfuse": true, "osxfuse": true, "mtmfs": true,
}

// sbomMountFilter lists the mounted filesystems once per scan.
func sbomMountFilter() func(string) bool {
	n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
	if err != nil || n <= 0 {
		return nil
	}
	buf := make([]unix.Statfs_t, n)
	n, err = unix.Getfsstat(buf, unix.MNT_NOWAIT)
	if err != nil {
		return nil
	}
	skip := map[string]bool{}
	for _, st := range buf[:n] {
		mp := unix.ByteSliceToString(st.Mntonname[:])
		if sbomSkipFSTypes[unix.ByteSliceToString(st.Fstypename[:])] && mp != "/" {
			skip[mp] = true
		}
	}
	return func(p string) bool { return skip[p] }
}

// lowerSBOMThreadPriority moves the calling (locked) thread to the Darwin
// background band, which throttles its disk I/O as well as its CPU.
func lowerSBOMThreadPriority() {
	const prioDarwinThread, prioDarwinBG = 3, 0x1000
	_ = unix.Setpriority(prioDarwinThread, 0, prioDarwinBG)
}
