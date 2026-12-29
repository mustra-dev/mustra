package agent

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A loop that never ends must not keep the database locked against the agent
// that is started next.
func TestSlowStopReleasesTheDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	store, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	a := &Agent{store: store, logger: slog.New(slog.NewTextHandler(&log, nil))}
	stop, cancel := context.WithCancel(context.Background())
	cancel()
	// finished is never closed: Run is still waiting for its loops.
	a.releaseStoreOnSlowStop(stop, make(chan struct{}), 10*time.Millisecond)

	next, err := OpenStore(path)
	if err != nil {
		t.Fatalf("the next agent cannot open the database: %v", err)
	}
	defer next.Close()
	if err := next.SaveAgentID("a1"); err != nil {
		t.Fatal(err)
	}
	// The loop that comes back late is refused, and closing again is safe.
	if err := store.SaveAgentID("late"); err == nil {
		t.Error("a write after the release was accepted")
	}
	if err := store.Close(); err != nil {
		t.Errorf("second close: %v", err)
	}
	if id, _ := next.LoadAgentID(); id != "a1" {
		t.Errorf("agent id = %q", id)
	}
	if !strings.Contains(log.String(), "releaseStoreOnSlowStop") {
		t.Error("the log does not say what was still running")
	}
}

// A stop in good time, and a Run that ends without being asked to stop (a
// restart in the same process), leave the store to Run's own Close.
func TestTimelyStopKeepsTheDatabase(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	a := &Agent{store: store, logger: slog.New(slog.DiscardHandler)}
	stopped, cancel := context.WithCancel(context.Background())
	cancel()
	for name, stop := range map[string]context.Context{"stopped": stopped, "restarting": context.Background()} {
		finished := make(chan struct{})
		watch := make(chan struct{})
		go func() { defer close(watch); a.releaseStoreOnSlowStop(stop, finished, time.Minute) }()
		time.Sleep(20 * time.Millisecond)
		close(finished)
		select {
		case <-watch:
		case <-time.After(30 * time.Second):
			t.Fatalf("%s: still watching after Run finished", name)
		}
		if err := store.SaveAgentID("a1"); err != nil {
			t.Fatalf("%s: the store was closed: %v", name, err)
		}
	}
}
