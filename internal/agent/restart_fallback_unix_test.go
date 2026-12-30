//go:build !windows

package agent

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Alpine has no shutdown(8): a deployment allowed to restart the endpoint
// failed after its installer had succeeded, and no restart could be scheduled.
func TestRestartWithoutShutdown(t *testing.T) {
	dir := t.TempDir()
	oldShutdown, oldReboot := shutdownPath, rebootPath
	t.Cleanup(func() { shutdownPath, rebootPath = oldShutdown, oldReboot })
	shutdownPath, rebootPath = filepath.Join(dir, "shutdown"), filepath.Join(dir, "reboot")

	if err := scheduleRestart(context.Background(), 0, "msg"); err == nil {
		t.Fatal("no way to restart, and no error")
	}

	marker := filepath.Join(dir, "rebooted")
	if err := os.WriteFile(rebootPath, []byte("#!/bin/sh\necho x >> '"+marker+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := scheduleRestart(ctx, 0, "msg"); err != nil {
		t.Fatal(err)
	}
	cancel() // the job is over before the countdown is
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := os.Stat(marker); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("reboot was never run")
		}
	}

	if err := os.WriteFile(shutdownPath, []byte("#!/bin/sh\necho \"$@\" > '"+marker+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := scheduleRestart(context.Background(), 5, "msg"); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(marker); string(got) != "-r +5 msg\n" {
		t.Errorf("shutdown got %q", got)
	}
}
