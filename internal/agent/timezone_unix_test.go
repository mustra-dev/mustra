//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestIanaZoneIn(t *testing.T) {
	for name, c := range map[string]struct {
		link  string
		files map[string]string
		want  string
	}{
		"linux":          {"/usr/share/zoneinfo/America/Los_Angeles", nil, "America/Los_Angeles"},
		"alpine":         {"/etc/zoneinfo/Europe/Berlin", nil, "Europe/Berlin"},
		"debian, copied": {"", map[string]string{"etc/localtime": "TZif2", "etc/timezone": "Etc/UTC\n"}, "Etc/UTC"},
		// FreeBSD's tzsetup copies the zone and keeps its name here.
		"freebsd":   {"", map[string]string{"etc/localtime": "TZif2", "var/db/zoneinfo": "Europe/Berlin\n"}, "Europe/Berlin"},
		"not known": {"", map[string]string{"etc/localtime": "TZif2", "etc/timezone": "\n"}, ""},
	} {
		root := t.TempDir()
		for _, d := range []string{"etc", "var/db"} {
			if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if c.link != "" {
			if err := os.Symlink(c.link, filepath.Join(root, "etc/localtime")); err != nil {
				t.Fatal(err)
			}
		}
		for f, body := range c.files {
			if err := os.WriteFile(filepath.Join(root, f), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if got := ianaZoneIn(root); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}
