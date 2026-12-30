package agent

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	bnats "github.com/mustra-dev/mustra/internal/nats"
)

// An endpoint that is offline for weeks is the one whose buffer grows, so the
// limits must hold there and not only once it is back.
func TestOutboxIsLimitedWhileOffline(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	add := func(subject string, age time.Duration) {
		t.Helper()
		if err := store.Enqueue(BufferedMessage{Subject: subject, Payload: []byte("{}"), Queued: time.Now().Add(-age)}); err != nil {
			t.Fatal(err)
		}
	}
	pending := func() int {
		t.Helper()
		n, err := store.Pending()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	stale := telemetryMaxAge + time.Hour
	add(bnats.AgentProcessEvents("a"), stale)
	add(bnats.AgentProcessEvents("a"), time.Minute)
	add(bnats.AgentActionResult("a"), stale)

	p := newDurablePublisher(&nats.Conn{}, nil, store, slog.New(slog.NewTextHandler(io.Discard, nil)))
	p.flushOnce(context.Background())
	if n := pending(); n != 2 {
		t.Fatalf("%d messages kept, want the recent events and the result", n)
	}

	// Going through the whole buffer every five seconds would cost more than
	// it saves.
	add(bnats.AgentProcessEvents("a"), stale)
	p.flushOnce(context.Background())
	if n := pending(); n != 3 {
		t.Errorf("%d messages kept; pruned again at once", n)
	}
	p.pruned = time.Now().Add(-offlinePruneEvery - time.Second)
	p.flushOnce(context.Background())
	if n := pending(); n != 2 {
		t.Errorf("%d messages kept after the interval", n)
	}
}
