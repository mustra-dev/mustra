package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A large database takes longer to dump or restore than a proxy waits, and
// than people keep a page open.
func TestBackupAndRestoreOutliveTheRequest(t *testing.T) {
	f := newReplacementFixture(t)
	fakePGTools(t)
	bin := t.TempDir()
	started := filepath.Join(bin, "started")
	slow := func(name, then string) {
		t.Helper()
		body := "#!/bin/sh\ntouch '" + started + "'\nsleep 1\n" + then + "\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	slow("pg_dump", "echo 'SELECT 1;'")
	slow("psql", "exit 0")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	restarted := make(chan struct{}, 1)
	old := restartAfterRestore
	restartAfterRestore = func() { restarted <- struct{}{} }
	t.Cleanup(func() { restartAfterRestore = old })

	admin := &store.User{ID: f.author.ID, Username: f.author.Username, IsAdmin: true}
	request := func(h http.HandlerFunc, path string) (rec *httptest.ResponseRecorder, hangUp func(), done chan struct{}) {
		ctx, cancel := context.WithCancel(auth.WithUser(context.Background(), admin))
		os.Remove(started)
		rec, done = httptest.NewRecorder(), make(chan struct{})
		go func() {
			h(rec, httptest.NewRequestWithContext(ctx, "POST", path, strings.NewReader("{}")))
			close(done)
		}()
		return rec, cancel, done
	}
	waitStarted := func() {
		t.Helper()
		for range 500 {
			if _, err := os.Stat(started); err == nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("the database tool never started")
	}

	rec, hangUp, done := request(f.s.handleCreateBackup, "/api/backups")
	waitStarted()
	hangUp()
	<-done
	all, err := f.s.listBackups()
	if err != nil || len(all) != 1 {
		t.Fatalf("the backup stopped with the request: %v %v %d %s", all, err, rec.Code, rec.Body)
	}

	path := "/api/backups/restore?confirm=replace-everything&id=" + all[0].ID
	rec, hangUp, done = request(f.s.handleRestoreBackup, path)
	waitStarted()
	// Trying again because the page gave up must not start a second one over
	// the first.
	again, forget, answered := request(f.s.handleRestoreBackup, path)
	<-answered
	forget()
	if again.Code != http.StatusConflict {
		t.Errorf("a second restore answered %d %s", again.Code, again.Body)
	}
	hangUp()
	<-done
	if rec.Code != http.StatusOK {
		t.Fatalf("the restore stopped with the request: %d %s", rec.Code, rec.Body)
	}
	select {
	case <-restarted:
	case <-time.After(5 * time.Second):
		t.Error("the server did not restart after the restore")
	}
}
