//go:build !windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

func (r *deployRunner) scriptForTest(t *testing.T, source string, timeout int, success ...int) (int, error) {
	t.Helper()
	step := proto.DeployStep{ID: "s", SuccessCodes: success, Script: &proto.DeployScript{Language: "shell", Source: source, TimeoutSeconds: timeout}}
	return r.command(context.Background(), proto.DeployPackagePlan{PackageID: "app", Operation: "install"}, proto.DeployAction{}, step, t.TempDir())
}

// An installer starts its program, which keeps the script's output open.
func TestDeployScriptLeavesAProgramRunning(t *testing.T) {
	r := deployTestRunner(t)
	pidFile := filepath.Join(t.TempDir(), "pid")
	code, err := r.scriptForTest(t, "sleep 60 & echo $! > "+pidFile+"; exit 0", 30)
	raw, _ := os.ReadFile(pidFile)
	pid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	if pid == 0 {
		t.Fatal("the program was not started")
	}
	defer syscall.Kill(pid, syscall.SIGKILL)
	if code != 0 || err != nil {
		t.Errorf("code %d, %v", code, err)
	}
	time.Sleep(100 * time.Millisecond)
	if syscall.Kill(pid, 0) != nil {
		t.Error("the program the installer started was ended with it")
	}

	// A code that counts as success does so here too, and any other fails.
	if _, err := r.scriptForTest(t, "sleep 5 & exit 7", 30, 7); err != nil {
		t.Errorf("exit 7 counts as success: %v", err)
	}
	if _, err := r.scriptForTest(t, "sleep 5 & exit 8", 30, 7); err == nil {
		t.Error("exit 8 passed")
	}
}

func TestDeployScriptOverItsTimeIsEndedWithAllItStarted(t *testing.T) {
	r := deployTestRunner(t)
	pidFile := filepath.Join(t.TempDir(), "pid")
	_, err := r.scriptForTest(t, "sleep 60 & echo $! > "+pidFile+"; wait", 1)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error %v", err)
	}
	raw, _ := os.ReadFile(pidFile)
	pid, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	for range 20 {
		if syscall.Kill(pid, 0) != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	// Where nothing reaps orphans, as in a container, it stays as a zombie.
	if stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid)); err == nil && strings.Contains(string(stat), ") Z ") {
		return
	}
	syscall.Kill(pid, syscall.SIGKILL)
	t.Error("what the script started survived its timeout")
}
