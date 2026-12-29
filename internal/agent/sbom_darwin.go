//go:build darwin

package agent

import (
	"slices"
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

// macSystemDirs are the places only macOS itself can write. All but the last
// are on the sealed system volume, which is mounted read-only and checked
// against Apple's signature; before macOS 11 they relied on System Integrity
// Protection alone. /Library/Apple is on the data volume and relies on it
// still, so it counts only while the folder carries its flag.
//
// Homebrew, the Command Line Tools and everything in /Applications can be
// written by an administrator or an installer, and are matched like any other
// software.
var macSystemDirs = []string{"/System/", "/usr/", "/bin/", "/sbin/"}

const macProtectedLibrary = "/Library/Apple/"

// macWritableDirs are the exceptions inside them: the data volume, which is
// mounted below /System, and what System Integrity Protection leaves open.
var macWritableDirs = []string{"/System/Volumes/", "/usr/local/", "/usr/libexec/cups/", "/usr/share/man/", "/usr/share/snmp/"}

// sbomManagedBy marks what macOS itself installed and updates.
func sbomManagedBy(p string) string { return macManagedBy(p, sipProtected) }

func macManagedBy(p string, protected func(dir string) bool) string {
	under := func(dir string) bool { return strings.HasPrefix(p, dir) }
	if slices.ContainsFunc(macWritableDirs, under) {
		return ""
	}
	if slices.ContainsFunc(macSystemDirs, under) || under(macProtectedLibrary) && protected(macProtectedLibrary) {
		return "os"
	}
	return ""
}

// sipProtected reports whether System Integrity Protection guards a folder
// (the "restricted" flag of ls -lO).
func sipProtected(dir string) bool {
	const restricted = 0x00080000 // SF_RESTRICTED
	var st unix.Stat_t
	return unix.Lstat(strings.TrimSuffix(dir, "/"), &st) == nil && st.Flags&restricted != 0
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
