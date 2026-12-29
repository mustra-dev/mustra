//go:build !windows

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestCrashReportsAreCountedOnceWithoutFollowingLinks(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	retired, outside := filepath.Join(dir, "Retired"), filepath.Join(t.TempDir(), "x.ips")
	if err := os.Mkdir(retired, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(path string, bug int, at time.Time) {
		t.Helper()
		if err := os.WriteFile(path, fmt.Appendf(nil, "{\"app_name\":\"App\",\"timestamp\":%q,\"bug_type\":\"%d\"}\n{\"secret\":1}", at.Format("2006-01-02 15:04:05.00 -0700"), bug), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(dir, "a.ips"), 309, now.Add(-time.Hour))
	write(filepath.Join(dir, "hang.ips"), 298, now.Add(-time.Hour))
	write(filepath.Join(dir, "old.ips"), 309, now.Add(-30*time.Hour))
	write(filepath.Join(dir, "a.txt"), 309, now)
	write(outside, 309, now.Add(-time.Hour))
	if err := os.Symlink(outside, filepath.Join(dir, "link.ips")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(dir, "pipe.ips"), 0o600); err != nil {
		t.Fatal(err)
	}
	seen, dirs := map[string]int64{}, []string{dir, retired, filepath.Join(dir, "missing")}
	if got, capped := newReports(dirs, now, seen); len(got) != 1 || got[0].Name != "App" || capped {
		t.Fatalf("%+v %v", got, capped)
	}
	// macOS moves a report once it has been sent.
	if err := os.Rename(filepath.Join(dir, "a.ips"), filepath.Join(retired, "a.ips")); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(dir, "b.ips"), 309, now.Add(-5*time.Minute))
	if got, _ := newReports(dirs, now, seen); len(got) != 1 {
		t.Errorf("second look: %+v", got)
	}
}

func TestBoundedLines(t *testing.T) {
	n := 0
	capped, err := boundedLines(t.Context(), func([]byte) { n++ }, "yes")
	if !capped || err != nil || n != stabilityMaxLines {
		t.Errorf("endless output: %d lines, capped %v, %v", n, capped, err)
	}
	n = 0
	if capped, err := boundedLines(t.Context(), func([]byte) { n++ }, "sh", "-c", "echo a; echo b"); capped || err != nil || n != 2 {
		t.Errorf("two lines: %d %v %v", n, capped, err)
	}
	if _, err := boundedLines(t.Context(), func([]byte) {}, "sh", "-c", "echo a; exit 3"); err == nil {
		t.Error("a command that failed read as an empty log")
	}
}
