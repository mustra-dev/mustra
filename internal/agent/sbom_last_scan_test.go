package agent

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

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
