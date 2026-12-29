package server

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The server was down at the hour: the backup is taken when it is back, also
// past midnight.
func TestNightlyBackupIsCaughtUp(t *testing.T) {
	never := func(time.Time) bool { return false }
	at := func(day, hour, minute int) time.Time {
		return time.Date(2026, 12, day, hour, minute, 0, 0, time.UTC)
	}
	for name, tc := range map[string]struct {
		now  time.Time
		hour int
		due  time.Time
	}{
		"in the hour":        {at(10, 2, 10), 2, at(10, 2, 0)},
		"later that day":     {at(10, 9, 0), 2, at(10, 2, 0)},
		"past midnight":      {at(11, 0, 10), 23, at(10, 23, 0)},
		"before today's one": {at(11, 1, 0), 2, at(10, 2, 0)},
	} {
		var n nightlyRun
		due := nightlyDue(tc.now, tc.hour)
		if !due.Equal(tc.due) {
			t.Errorf("%s: due %s, want %s", name, due, tc.due)
		}
		if !n.start(tc.now, due, never) {
			t.Errorf("%s: not taken", name)
		}
		if n.start(tc.now.Add(15*time.Minute), due, never) {
			t.Errorf("%s: a failed one is tried again after 15 minutes", name)
		}
		if !n.start(tc.now.Add(time.Hour), due, never) {
			t.Errorf("%s: a failed one is not tried again after an hour", name)
		}
		n.done = due
		if n.start(tc.now.Add(3*time.Hour), due, never) {
			t.Errorf("%s: taken again after its archive was deleted", name)
		}
	}
}

func TestOnlyTheNightlyBackupCountsAsTaken(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MUSTRA_BACKUP_DIR", dir)
	s := &Server{logger: slog.New(slog.DiscardHandler)}
	due := time.Date(2026, 12, 10, 2, 0, 0, 0, time.UTC)
	add := func(id, by string, at time.Time) {
		writeArchive(t, dir, id, BackupManifest{ID: id, CreatedBy: by, CreatedAt: at}, nil)
	}
	add("bk-yesterday", "scheduled", due.AddDate(0, 0, -1))
	add("bk-manual", "admin", due.Add(5*time.Minute))
	if s.nightlyTakenSince(due) {
		t.Error("a backup taken by hand replaced the nightly one")
	}
	add("bk-nightly", "scheduled", due.Add(10*time.Minute))
	if !s.nightlyTakenSince(due) {
		t.Error("the nightly backup is not found")
	}
}

// Only an archive nobody writes any more is removed, and no finished one.
func TestUnfinishedBackupsAreRemoved(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MUSTRA_BACKUP_DIR", dir)
	s := &Server{logger: slog.New(slog.DiscardHandler)}
	now := time.Now()
	for name, age := range map[string]time.Duration{
		".partial-old": 3 * time.Hour, ".partial-running": 20 * time.Minute, "bk-1.tar.gz": 3 * time.Hour,
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	s.removePartialBackups(now)
	for name, kept := range map[string]bool{".partial-old": false, ".partial-running": true, "bk-1.tar.gz": true} {
		if _, err := os.Stat(filepath.Join(dir, name)); (err == nil) != kept {
			t.Errorf("%s: kept = %v, want %v", name, err == nil, kept)
		}
	}
}
