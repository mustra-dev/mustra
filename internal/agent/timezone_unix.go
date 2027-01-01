//go:build !windows

package agent

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
)

// ianaZone reads the zone the way the C library does: $TZ, then the
// /etc/localtime symlink (…/zoneinfo/America/Los_Angeles on Linux and
// macOS), then Debian's /etc/timezone, then /var/db/zoneinfo, where
// FreeBSD's tzsetup writes the name: its /etc/localtime is a copy. Without a
// name the server knows only today's offset, and a window in the endpoint's
// own time is an hour off after the next clock change.
func ianaZone() string {
	if tz := strings.TrimPrefix(strings.TrimSpace(os.Getenv("TZ")), ":"); tz != "" && !strings.HasPrefix(tz, "/") {
		return tz
	}
	return ianaZoneIn("/")
}

func ianaZoneIn(root string) string {
	if target, err := os.Readlink(filepath.Join(root, "etc/localtime")); err == nil {
		target = filepath.ToSlash(target)
		if i := strings.Index(target, "zoneinfo/"); i >= 0 {
			return strings.TrimPrefix(target[i+len("zoneinfo/"):], "posix/")
		}
	}
	for _, name := range []string{"etc/timezone", "var/db/zoneinfo"} {
		if b, err := os.ReadFile(filepath.Join(root, name)); err == nil && len(bytes.TrimSpace(b)) > 0 {
			return string(bytes.TrimSpace(b))
		}
	}
	return ""
}
