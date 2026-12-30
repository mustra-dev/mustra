package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Whoever takes a backup or restores one learns why it failed and what state
// that left, not a request ID.
func TestBackupAndRestoreFailuresSayWhy(t *testing.T) {
	f := newReplacementFixture(t)
	fakePGTools(t)
	admin := &store.User{ID: f.author.ID, Username: f.author.Username, IsAdmin: true}
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	tool := func(name, script string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	call := func(h http.HandlerFunc, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("POST", path, strings.NewReader("{}"))
		f.s.scrubInternalErrors(h).ServeHTTP(rec, req.WithContext(auth.WithUser(context.Background(), admin)))
		return rec
	}
	const (
		full = "could not write to file: No space left on device"
		down = "connection refused"
	)
	stopped := 0
	f.s.stopLoops = func() { stopped++ }
	t.Cleanup(func() { f.s.stopLoops = nil })
	for stderr, code := range map[string]int{full: http.StatusInsufficientStorage, down: http.StatusServiceUnavailable} {
		tool("pg_dump", "echo '"+stderr+"' >&2; exit 1")
		if rec := call(f.s.handleCreateBackup, "/api/backups"); rec.Code != code || !strings.Contains(rec.Body.String(), stderr) || !strings.Contains(rec.Body.String(), "no backup was written") {
			t.Errorf("backup with %q: %d %s", stderr, rec.Code, rec.Body)
		}
	}
	tool("pg_dump", "echo 'SELECT 1;'")
	if rec := call(f.s.handleCreateBackup, "/api/backups"); rec.Code != http.StatusOK {
		t.Fatalf("backup: %d %s", rec.Code, rec.Body)
	}
	all, err := f.s.listBackups()
	if err != nil || len(all) != 1 {
		t.Fatalf("a failed backup left an archive: %v %v", all, err)
	}
	old := restartAfterRestore
	restarted := make(chan struct{}, 4)
	restartAfterRestore = func() { restarted <- struct{}{} }
	t.Cleanup(func() { restartAfterRestore = old })
	path := "/api/backups/restore?confirm=replace-everything&id=" + all[0].ID
	for stderr, code := range map[string]int{full: http.StatusInsufficientStorage, down: http.StatusServiceUnavailable} {
		tool("psql", "echo '"+stderr+"' >&2; exit 1")
		if rec := call(f.s.handleRestoreBackup, path); rec.Code != code || !strings.Contains(rec.Body.String(), stderr) || !strings.Contains(rec.Body.String(), "nothing was changed") {
			t.Errorf("restore with %q: %d %s", stderr, rec.Code, rec.Body)
		}
	}
	if stopped != 0 {
		t.Error("a restore that changed nothing stopped the server's loops")
	}
	tool("psql", "exit 0")
	if rec := call(f.s.handleRestoreBackup, path); rec.Code != http.StatusOK || stopped != 1 {
		t.Errorf("restore: %d %s, loops stopped %d times", rec.Code, rec.Body, stopped)
	}
	<-restarted
}
