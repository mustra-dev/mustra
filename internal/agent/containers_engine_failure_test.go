//go:build darwin || linux

package agent

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// twoEngines is a host running Docker and Podman, and what Docker's socket
// does now: 0 answers, 1 refuses, 2 hangs.
func twoEngines(t *testing.T) (*containerCollector, *atomic.Int32) {
	t.Helper()
	dir, err := os.MkdirTemp("", "engine")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	var mood atomic.Int32
	docker, podman := filepath.Join(dir, "docker.sock"), filepath.Join(dir, "podman.sock")
	serveSocket(t, docker, func(w http.ResponseWriter, r *http.Request) {
		switch mood.Load() {
		case 1:
			w.WriteHeader(http.StatusInternalServerError)
		case 2:
			<-r.Context().Done()
		default:
			containersNamed("web")(w, r)
		}
	})
	serveSocket(t, podman, containersNamed("db"))
	return &containerCollector{sockets: []string{docker, podman}, logger: slog.New(slog.DiscardHandler)}, &mood
}

// The server compares snapshots: an engine that did not answer once must not
// read as its containers having been removed.
func TestAnEngineThatFailsKeepsItsContainers(t *testing.T) {
	wait := hostEngineTimeout
	hostEngineTimeout = 300 * time.Millisecond
	t.Cleanup(func() { hostEngineTimeout = wait })
	c, mood := twoEngines(t)
	both := "docker//web podman//db"
	for _, m := range []int32{0, 1, 2, 2, 2, 2, 0} {
		mood.Store(m)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		got, err := c.collect(ctx)
		cancel()
		if err != nil || names(got) != both {
			t.Fatalf("Docker's state %d: %q, %v; want %q", m, names(got), err, both)
		}
	}
}

// Never read since the agent started, its containers are unknown: the server
// keeps the snapshot it has. An engine broken for good must not hide the
// other one for good.
func TestAnEngineNeverReadDoesNotHideTheOtherForGood(t *testing.T) {
	c, mood := twoEngines(t)
	mood.Store(1)
	for i := 1; i <= engineGrace; i++ {
		if got, err := c.collect(context.Background()); err == nil {
			t.Fatalf("collection %d reported %q as everything there is", i, names(got))
		}
	}
	got, err := c.collect(context.Background())
	if err != nil || names(got) != "podman//db" {
		t.Fatalf("got %q, %v", names(got), err)
	}
	mood.Store(0)
	if got, err := c.collect(context.Background()); err != nil || len(got) != 2 {
		t.Fatalf("once it works: %q, %v", names(got), err)
	}
}

// An engine that was removed, or that stays switched off, is gone.
func TestAnEngineSwitchedOffIsForgotten(t *testing.T) {
	c, _ := twoEngines(t)
	if got, err := c.collect(context.Background()); err != nil || len(got) != 2 {
		t.Fatalf("%q, %v", names(got), err)
	}
	docker := c.sockets[0]
	if err := os.Remove(docker); err != nil {
		t.Fatal(err)
	}
	refusingSocket(t, docker)
	for i := 1; i <= engineGrace; i++ {
		if got, err := c.collect(context.Background()); err != nil || len(got) != 2 {
			t.Fatalf("restarting, collection %d: %q, %v", i, names(got), err)
		}
	}
	if got, err := c.collect(context.Background()); err != nil || names(got) != "podman//db" {
		t.Fatalf("switched off: %q, %v", names(got), err)
	}
	serveAgain, _ := twoEngines(t)
	if _, err := serveAgain.collect(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(serveAgain.sockets[0]); err != nil {
		t.Fatal(err)
	}
	if got, err := serveAgain.collect(context.Background()); err != nil || names(got) != "podman//db" {
		t.Fatalf("removed: %q, %v", names(got), err)
	}
}
