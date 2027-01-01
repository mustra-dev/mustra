package agent

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

// A scan that the agent's own stop cut short reported nothing. Noting it as
// done left the endpoint without a report until the next day, and a laptop
// that is shut down every day without one for good.
func TestAnInterruptedSoftwareScanIsNotNotedAsDone(t *testing.T) {
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	log := slog.New(slog.DiscardHandler)
	a := &Agent{agentID: "agt-0123456789abcdef", logger: log, store: store, pub: newDurablePublisher(&nats.Conn{}, nil, store, log),
		cfg: Config{DataDir: filepath.Join(dir, "agent.db"), SBOMRoots: []string{t.TempDir()}, NoContainerImageScan: true}}

	stopped, stop := context.WithCancel(context.Background())
	stop()
	a.runSBOMScan(stopped, "schedule")
	if _, err := os.Stat(a.sbomLastScanPath()); !os.IsNotExist(err) {
		t.Errorf("the interrupted scan was noted as done: %v", err)
	}
	a.runSBOMScan(context.Background(), "schedule")
	if _, err := os.Stat(a.sbomLastScanPath()); err != nil {
		t.Errorf("a finished scan was not noted: %v", err)
	}
}

// A scan noted while the clock was ahead must not put off the next one until
// that date, which can be years away.
func TestSBOMScanNotedAheadOfTheClock(t *testing.T) {
	a := &Agent{cfg: Config{DataDir: filepath.Join(t.TempDir(), "agent.db")}}
	const day = 24 * time.Hour
	for _, c := range []struct {
		name     string
		last     string
		interval time.Duration
		min, max time.Duration
	}{
		{"never scanned", "", day, sbomStartDelay, sbomStartDelay},
		{"unreadable", "yesterday", day, sbomStartDelay, sbomStartDelay},
		{"an hour ago", time.Now().Add(-time.Hour).Format(time.RFC3339), day, 22 * time.Hour, 23 * time.Hour},
		{"overdue", time.Now().Add(-3 * day).Format(time.RFC3339), day, sbomStartDelay, sbomStartDelay},
		{"years ahead", time.Now().Add(900 * day).Format(time.RFC3339), day, sbomStartDelay, day},
		{"off", time.Now().Format(time.RFC3339), -1, 300 * day, 400 * day},
	} {
		if err := os.WriteFile(a.sbomLastScanPath(), []byte(c.last), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := a.untilSBOMScan(c.interval); got < c.min || got > c.max {
			t.Errorf("%s: the next scan is in %v, want %v to %v", c.name, got, c.min, c.max)
		}
	}
}
