package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// A loop still in a collection takes the newest interval when it is done,
// and whoever sends one never waits for it.
func TestIntervalReachesABusySensorLoop(t *testing.T) {
	ch := make(chan time.Duration, 1)
	sent := make(chan struct{})
	go func() {
		setInterval(ch, time.Hour)
		setInterval(ch, 5*time.Millisecond)
		close(sent)
	}()
	select {
	case <-sent:
	case <-time.After(30 * time.Second):
		t.Fatal("setting an interval waited for the loop")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	runs := make(chan struct{})
	a := &Agent{logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	go a.runSensorLoop(ctx, proto.SensorProcesses, time.Hour, ch, func(ctx context.Context) (any, error) {
		select {
		case runs <- struct{}{}:
		case <-ctx.Done():
		}
		return nil, errors.New("nothing to publish")
	})
	for i := range 2 {
		select {
		case <-runs:
		case <-time.After(30 * time.Second):
			t.Fatalf("collection %d never ran: the new interval was lost", i+1)
		}
	}
}

func TestNPMLockAliasesUseTheRealName(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "v3", "package-lock.json"),
		`{"lockfileVersion":3,"packages":{"node_modules/old-lodash":{"name":"lodash","version":"4.17.20"}}}`)
	writeFile(t, filepath.Join(root, "v1", "package-lock.json"),
		`{"lockfileVersion":1,"dependencies":{"old-core":{"version":"npm:@babel/core@7.12.3"}}}`)
	rep := scanSBOM(context.Background(), sbomConfig{Roots: []string{root}}, defaultSBOMLimits)
	got := map[string]string{}
	for _, c := range rep.Components {
		got[c.Name] = c.Version
	}
	if len(got) != 2 || got["lodash"] != "4.17.20" || got["@babel/core"] != "7.12.3" {
		t.Errorf("got %v", got)
	}
}
