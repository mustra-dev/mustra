package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProgramsAreStagedWhereTheyCanRun(t *testing.T) {
	tmp, cache := t.TempDir(), t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TMP", tmp) // Windows
	oldNoExec, oldFallback := mountedNoExec, execDirFallback
	t.Cleanup(func() { mountedNoExec, execDirFallback = oldNoExec, oldFallback })
	execDirFallback = cache
	noexec := map[string]bool{}
	mountedNoExec = func(dir string) bool { return noexec[filepath.Dir(dir)] }
	made := func() string {
		t.Helper()
		dir, err := execTempDir("mustra-sensor-")
		if err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(dir); err != nil || !fi.IsDir() || !strings.HasPrefix(filepath.Base(dir), "mustra-sensor-") {
			t.Fatalf("%s: %v", dir, err)
		}
		return filepath.Dir(dir)
	}
	count := func(dir string) int {
		e, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		return len(e)
	}

	if got := made(); got != tmp {
		t.Errorf("normally staged in %s", got)
	}
	noexec[tmp] = true
	old, recent := filepath.Join(cache, "mustra-sensor-1"), filepath.Join(cache, "mustra-sensor-2")
	for _, d := range []string{old, recent, filepath.Join(cache, "man")} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	long := time.Now().Add(-60 * 24 * time.Hour)
	for _, d := range []string{old, filepath.Join(cache, "man")} {
		if err := os.Chtimes(d, long, long); err != nil {
			t.Fatal(err)
		}
	}
	if got := made(); got != cache {
		t.Errorf("with a noexec temporary folder staged in %s", got)
	}
	if n := count(tmp); n != 1 { // the first one
		t.Errorf("%d folders in the temporary folder, want 1", n)
	}
	if _, err := os.Stat(old); err == nil {
		t.Error("a folder left behind long ago is still there")
	}
	if n := count(cache); n != 3 { // the recent one, somebody else's, the new one
		t.Errorf("%d folders in the cache, want 3", n)
	}
	// Nowhere to run programs: scripts still work from the temporary folder.
	noexec[cache] = true
	if got := made(); got != tmp || count(cache) != 3 {
		t.Errorf("with both noexec staged in %s, %d folders in the cache", got, count(cache))
	}
	execDirFallback = filepath.Join(cache, "missing")
	if got := made(); got != tmp {
		t.Errorf("without a cache staged in %s", got)
	}
}
