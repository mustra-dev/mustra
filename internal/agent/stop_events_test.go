package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/sigma"
)

func outboxOf(t *testing.T, a *Agent, subject string) string {
	t.Helper()
	batch, err := a.store.PeekBatch(50)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, e := range batch {
		if strings.HasSuffix(e.Msg.Subject, subject) {
			out.Write(e.Msg.Payload)
		}
	}
	return out.String()
}

// Events are gathered for five seconds. An agent that is stopped, restarted or
// updated in that time still knows them, and whoever stops it to hide
// something has just done it.
func TestStoppedWatchersSendWhatTheyGathered(t *testing.T) {
	stopped, cancel := context.WithCancel(context.Background())
	cancel()

	t.Run("processes", func(t *testing.T) {
		a := helpAgent(t)
		pw := &procWatcher{agent: a, events: make(chan proto.ProcessEvent, 8), pending: map[string]*proto.ProcessEvent{}, since: time.Now()}
		pw.record(proto.ProcessEvent{Name: "gathered", At: time.Now()})
		pw.events <- proto.ProcessEvent{Name: "queued", At: time.Now()}
		pw.stop(stopped)
		if got := outboxOf(t, a, ".procevents"); !strings.Contains(got, "gathered") || !strings.Contains(got, "queued") {
			t.Errorf("sent %q", got)
		}
	})
	t.Run("recorder", func(t *testing.T) {
		a := helpAgent(t)
		r := &recorder{agent: a, events: make(chan proto.RecorderEvent, 8), pending: map[string]*proto.RecorderEvent{}, since: time.Now()}
		r.record(proto.RecorderEvent{Kind: "logon", Summary: "gathered", At: time.Now()})
		r.emit(proto.RecorderEvent{Kind: sigma.KindLog, Summary: "queued"})
		r.stop(stopped)
		if got := outboxOf(t, a, ".recevents"); !strings.Contains(got, "gathered") || !strings.Contains(got, "queued") {
			t.Errorf("sent %q", got)
		}
	})
	t.Run("files", func(t *testing.T) {
		a := helpAgent(t)
		w, err := fsnotify.NewWatcher()
		if err != nil {
			t.Skip(err)
		}
		defer w.Close()
		dir := t.TempDir()
		if err := w.Add(dir); err != nil {
			t.Fatal(err)
		}
		gathered := fullPath("/etc/gathered")
		watchAlso(t, gathered, dir)
		fw := &fileWatcher{agent: a, watcher: w, pending: map[string]proto.FileEvent{}, since: time.Now()}
		fw.record(fsnotify.Event{Name: gathered, Op: fsnotify.Write})
		if err := os.WriteFile(filepath.Join(dir, "queued"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		time.Sleep(200 * time.Millisecond) // for the kernel to say so
		fw.stop(stopped)
		got := outboxOf(t, a, ".fileevents")
		if !strings.Contains(got, "gathered") || !strings.Contains(got, "queued") {
			t.Errorf("sent %q", got)
		}
		var batch proto.FileEventBatch
		if json.Unmarshal([]byte(got), &batch) != nil || len(batch.Events) != 2 {
			t.Errorf("batch %+v", batch)
		}
	})
}
