package agent

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A reload command that starts a daemon leaves it holding the command's
// output. Waiting for that to close kept the certificate job, and every later
// one on the endpoint, from ever ending.
func TestReloadThatLeavesADaemonBehindEnds(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix shell integration")
	}
	old := softwareWaitDelay
	softwareWaitDelay = 200 * time.Millisecond
	defer func() { softwareWaitDelay = old }()

	start := time.Now()
	out, err := runReload(context.Background(), "sleep 8 & echo reloaded")
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the reload ended after %v, with what it left running", took)
	}
	if err != nil || strings.TrimSpace(out) != "reloaded" {
		t.Errorf("got %q, %v; want a reload that succeeded", out, err)
	}
	// What it left behind does not make a failed reload a success.
	if _, err := runReload(context.Background(), "sleep 8 & exit 3"); err == nil {
		t.Error("a reload that exited with 3 was reported as done")
	}
}
