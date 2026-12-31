//go:build !windows

package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

func runShellBounded(t *testing.T, req proto.ShellRequest, within time.Duration) proto.ShellReply {
	t.Helper()
	done := make(chan proto.ShellReply, 1)
	go func() { done <- (&Agent{}).runShellCommand(context.Background(), req) }()
	select {
	case r := <-done:
		return r
	case <-time.After(within):
		t.Fatalf("%q still held the shell after %s", req.Command, within)
		return proto.ShellReply{}
	}
}

// Something started in the background keeps the output pipe. It must not
// keep the shell with it, and must be left running.
func TestShellDoesNotWaitForBackgroundChildren(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pids")
	r := runShellBounded(t, proto.ShellRequest{Command: "sleep 30 & echo $! > " + pidFile + "; echo started"}, softwareWaitDelay+5*time.Second)
	pids := readPIDs(t, pidFile)
	t.Cleanup(func() { _ = syscall.Kill(pids[0], syscall.SIGKILL) })
	if r.ExitCode != 0 || r.Error != "" || !strings.Contains(r.Output, "started") {
		t.Errorf("reply %+v", r)
	}
	if !processAlive(t, pids[0]) {
		t.Error("the background process was killed")
	}
}

// The time limit ends the command, not only the shell it was typed into.
func TestShellTimeoutEndsTheWholeCommand(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pids")
	r := runShellBounded(t, proto.ShellRequest{Command: "sh -c 'echo $$ > " + pidFile + "; echo first; sleep 30' | cat", TimeoutSec: 1}, 5*time.Second)
	if !strings.Contains(r.Error, "timed out") || r.ExitCode == 0 || !strings.Contains(r.Output, "first") {
		t.Errorf("reply %+v", r)
	}
	pid := readPIDs(t, pidFile)[0]
	for end := time.Now().Add(2 * time.Second); processAlive(t, pid) && time.Now().Before(end); {
		time.Sleep(50 * time.Millisecond)
	}
	if processAlive(t, pid) {
		_ = syscall.Kill(pid, syscall.SIGKILL)
		t.Error("the command outlived its time limit")
	}
}

// Output past the limit is dropped as it arrives, not kept in memory until
// the command ends.
func TestShellOutputIsBoundedInMemory(t *testing.T) {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	r := runShellBounded(t, proto.ShellRequest{Command: "head -c 100000000 /dev/zero | tr '\\0' x; exit 3"}, 60*time.Second)
	runtime.ReadMemStats(&after)
	if !r.Truncated || len(r.Output) != maxShellOutput || r.ExitCode != 3 {
		t.Errorf("truncated %v, %d bytes, exit %d", r.Truncated, len(r.Output), r.ExitCode)
	}
	if used := after.TotalAlloc - before.TotalAlloc; used > 20<<20 {
		t.Errorf("%d MB allocated for a reply of at most 256 KB", used>>20)
	}
}

// A service has no HOME, and root's home is not /root everywhere.
func TestShellCdHome(t *testing.T) {
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	for cmd, want := range map[string]string{"cd": home, "cd ~": home, "cd ~/sub": filepath.Join(home, "sub")} {
		if r := runShellBounded(t, proto.ShellRequest{Command: cmd}, 5*time.Second); r.WorkingDir != want || r.ExitCode != 0 {
			t.Errorf("%q: %+v, want %s", cmd, r, want)
		}
	}
	t.Setenv("HOME", "")
	if got := shellHome(); !filepath.IsAbs(got) {
		t.Errorf("home without HOME is %q", got)
	}
	// More than one line is a script, for the shell to read.
	if r := runShellBounded(t, proto.ShellRequest{Command: "cd /\necho hello"}, 5*time.Second); r.Output != "hello\n" {
		t.Errorf("two lines answered %+v", r)
	}
}

// One person's slow command must not hold up another's: the server stops
// waiting after 75 seconds, and the command would run after it was reported
// as failed.
func TestShellCommandsDoNotWaitForEachOther(t *testing.T) {
	nc, err := gonats.Connect(natsServerForTest(t))
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a := &Agent{nc: nc, agentID: "agt-shell", logger: slog.New(slog.DiscardHandler)}
	sub, err := a.subscribeShell(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()
	slow, err := json.Marshal(proto.ShellRequest{SessionID: "sh-1", Command: "sleep 20", TimeoutSec: 30})
	if err != nil {
		t.Fatal(err)
	}
	if err := nc.Publish(bnats.Shell("agt-shell"), slow); err != nil {
		t.Fatal(err)
	}
	quick, err := json.Marshal(proto.ShellRequest{SessionID: "sh-2", Command: "echo quick"})
	if err != nil {
		t.Fatal(err)
	}
	msg, err := nc.Request(bnats.Shell("agt-shell"), quick, 5*time.Second)
	if err != nil {
		t.Fatalf("the second session got no answer while the first was busy: %v", err)
	}
	var reply proto.ShellReply
	if err := json.Unmarshal(msg.Data, &reply); err != nil || reply.Output != "quick\n" {
		t.Errorf("reply %+v %v", reply, err)
	}
}

// A directory may be named as the shell would read it. One that is not there
// is still an error, and leaves the session where it was.
func TestShellCdReadsNamesAsTheShellDoes(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"My Files/deep", "app-1.2", "$literal"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TEST_CD_DIR", dir)
	a := &Agent{}
	for command, want := range map[string]string{
		`cd My\ Files`:         "My Files",
		`cd "My Files"/deep`:   "My Files/deep",
		`cd app-*`:             "app-1.2",
		`cd $TEST_CD_DIR`:      "",
		`cd $literal`:          "$literal",
		`cd "My Files"`:        "My Files",
		`cd My\ Files/deep/..`: "My Files",
	} {
		r := a.runShellCommand(t.Context(), proto.ShellRequest{Command: command, WorkingDir: dir})
		if r.ExitCode != 0 || r.Error != "" || r.WorkingDir != filepath.Join(dir, want) {
			t.Errorf("%s: %+v", command, r)
		}
	}
	for _, command := range []string{"cd nowhere", "cd $NOT_SET_ANYWHERE/x", "cd no-*"} {
		if r := a.runShellCommand(t.Context(), proto.ShellRequest{Command: command, WorkingDir: dir}); r.ExitCode == 0 || r.WorkingDir != dir {
			t.Errorf("%s: %+v", command, r)
		}
	}
}
