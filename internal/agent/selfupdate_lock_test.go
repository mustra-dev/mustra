package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/updatesig"
)

// Two updaters on the same files once left an endpoint with no agent
// binary at all; only one may hold the lock, and a dead one's lock expires.
func TestUpdateLockIsExclusive(t *testing.T) {
	dir := t.TempDir()
	release, ok := acquireUpdateLock(dir)
	if !ok {
		t.Fatal("first updater could not take the lock")
	}
	if _, ok := acquireUpdateLock(dir); ok {
		t.Fatal("second updater took a held lock")
	}
	if _, busy := updateInProgress(dir); !busy {
		t.Error("a held lock should read as an update in progress")
	}
	release()
	if _, ok := acquireUpdateLock(dir); !ok {
		t.Fatal("lock not reusable after release")
	}
	old := time.Now().Add(-updateStale - time.Minute)
	if err := os.Chtimes(filepath.Join(dir, updateLockFile), old, old); err != nil {
		t.Fatal(err)
	}
	if _, ok := acquireUpdateLock(dir); !ok {
		t.Error("a stale lock should be taken over")
	}
}

func TestUpdateInProgressFromPendingState(t *testing.T) {
	dir := t.TempDir()
	write := func(started time.Time) {
		raw, _ := json.Marshal(updateState{Version: "0.57.3", Started: started})
		if err := os.WriteFile(filepath.Join(dir, updateStateFile), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(time.Now())
	if v, busy := updateInProgress(dir); !busy || v != "0.57.3" {
		t.Errorf("fresh pending update: got %q, %v", v, busy)
	}
	write(time.Now().Add(-updateStale - time.Minute))
	if _, busy := updateInProgress(dir); busy {
		t.Error("an abandoned pending update should not block a new one")
	}
}

// A second updater whose staged build is gone must not move the installed
// binary; that move is what lost the binary.
func TestApplyUpdateWithoutStagedBuildTouchesNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("waits out the updater's 2s grace")
	}
	dir := t.TempDir()
	exe := filepath.Join(dir, "mustra-agent")
	if err := os.WriteFile(exe, []byte("installed"), 0o755); err != nil {
		t.Fatal(err)
	}
	st := updateState{Exe: exe, New: exe + ".new", Previous: exe + ".previous", Version: "0.57.3", DataDir: dir, Started: time.Now()}
	raw, _ := json.Marshal(st)
	statePath := filepath.Join(dir, updateStateFile)
	if err := os.WriteFile(statePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	// The check comes before the service is stopped, so nothing outside
	// dir is touched here.
	if err := ApplyUpdate(statePath, slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil {
		t.Fatal("expected a failure with no staged build")
	}
	if b, err := os.ReadFile(exe); err != nil || string(b) != "installed" {
		t.Fatalf("installed binary was disturbed: %q, %v", b, err)
	}
}

// The agent waits for the detached updater to take its lock before saying
// "updating"; one that never starts withdraws the staged update so the
// next try is not refused as already in progress.
func TestConfirmHelperStarted(t *testing.T) {
	dir := t.TempDir()
	state := filepath.Join(dir, updateStateFile)
	staged := filepath.Join(dir, "agent.new")
	write := func() {
		if err := os.WriteFile(state, []byte(`{"version":"9.9.9"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(staged, []byte("new build"), 0o700); err != nil {
			t.Fatal(err)
		}
	}

	write()
	go func() {
		time.Sleep(300 * time.Millisecond)
		_ = os.WriteFile(filepath.Join(dir, updateLockFile), []byte("1\n"), 0o600)
	}()
	if err := confirmHelperStarted(dir, state, staged, "helper", 3*time.Second); err != nil {
		t.Fatalf("an updater that took its lock: %v", err)
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatal("a started update lost its state file")
	}

	_ = os.Remove(filepath.Join(dir, updateLockFile))
	write()
	err := confirmHelperStarted(dir, state, staged, "helper", 400*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "did not start") {
		t.Fatalf("an updater that never started: %v", err)
	}
	if v, busy := updateInProgress(dir); busy {
		t.Fatalf("withdrawn update still blocks retries (%q)", v)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Fatal("the staged build was left behind")
	}
}

// The updater leaves its result behind after the new build has started, so it
// is still there at the next update. It was taken for that update's, and an
// updater that never started was reported as "updating".
func TestAnOldResultDoesNotHideAnUpdaterThatDidNotStart(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "mustra-agent")
	staged := exe + ".new"
	for _, p := range []string{exe, staged} {
		if err := os.WriteFile(p, []byte("build"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	old, _ := json.Marshal(updateResult{OK: true, Version: "1.27.0", At: time.Now().Add(-24 * time.Hour)})
	if err := os.WriteFile(filepath.Join(dir, updateResultFile), old, 0o600); err != nil {
		t.Fatal(err)
	}
	spawn, wait := spawnUpdateHelper, helperStartWait
	t.Cleanup(func() { spawnUpdateHelper, helperStartWait = spawn, wait })
	helperStartWait = 300 * time.Millisecond
	spawnUpdateHelper = func(context.Context, string, string) error { return nil } // blocked: started, says the launcher
	a := &Agent{cfg: Config{DataDir: filepath.Join(dir, "mustra-agent.db")}, logger: slog.New(slog.DiscardHandler)}
	if out, err := a.applyStagedUpdate(t.Context(), exe, staged, updatesig.Manifest{Version: "1.29.0"}, nil); err == nil {
		t.Fatalf("answered %q for an updater that never started", out)
	}
	if v, busy := updateInProgress(dir); busy {
		t.Errorf("the next try is refused: an update to %q is in progress", v)
	}
}

// With no room for the updater's own copy nothing is being applied, and the
// next try must not be told that something is.
func TestAnUpdateThatCannotBeStagedIsWithdrawn(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "mustra-agent")
	staged := exe + ".new"
	for _, p := range []string{exe, staged} {
		if err := os.WriteFile(p, []byte("build"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A folder in the way stands in for a full disk.
	if err := os.Mkdir(filepath.Join(dir, "mustra-agent-updater"+exeSuffix()+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: Config{DataDir: filepath.Join(dir, "mustra-agent.db")}, logger: slog.New(slog.DiscardHandler)}
	if _, err := a.applyStagedUpdate(t.Context(), exe, staged, updatesig.Manifest{Version: "1.29.0"}, nil); err == nil {
		t.Fatal("staged over a folder")
	}
	if v, busy := updateInProgress(dir); busy {
		t.Errorf("the next try is refused: an update to %q is in progress", v)
	}
	if _, err := os.Stat(staged); !os.IsNotExist(err) {
		t.Error("the downloaded build was left behind")
	}
}

// An updater that died while the clock was ahead left files dated in the
// future, and every update was refused until that time came. They block for
// as long as any other now, and no shorter: their updater may be running.
func TestUpdateFilesFromTheFutureExpire(t *testing.T) {
	for _, name := range []string{updateLockFile, updateStateFile} {
		dir := t.TempDir()
		path := filepath.Join(dir, name)
		future := time.Now().Add(30 * 24 * time.Hour)
		raw, _ := json.Marshal(updateState{Version: "1.46.0", Started: future})
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, future, future); err != nil {
			t.Fatal(err)
		}
		if _, busy := updateInProgress(dir); !busy {
			t.Errorf("%s: a running updater whose clock was set back is raced", name)
		}
		if name == updateLockFile {
			if _, ok := acquireUpdateLock(dir); ok {
				t.Error("its lock was taken over at once")
			}
		}
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if time.Until(fi.ModTime()) > time.Minute {
			t.Fatalf("%s is still dated %s", name, fi.ModTime())
		}
		old := fi.ModTime().Add(-updateStale - time.Minute)
		if err := os.Chtimes(path, old, old); err != nil {
			t.Fatal(err)
		}
		if _, busy := updateInProgress(dir); busy {
			t.Errorf("%s: still busy after %s", name, updateStale)
		}
	}
}
