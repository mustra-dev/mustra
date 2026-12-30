package server

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

// TestLockedWriterKeepsBothStreams pins the fix for pushes that came back
// with an empty transcript: stdout and stderr are copied concurrently, and
// every write from both must land.
func TestLockedWriterKeepsBothStreams(t *testing.T) {
	var buf bytes.Buffer
	w := &lockedWriter{w: &buf}
	const writers, writes = 2, 2000
	var wg sync.WaitGroup
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < writes; j++ {
				w.Write([]byte("x\n"))
			}
		}()
	}
	wg.Wait()
	if got := strings.Count(buf.String(), "x\n"); got != writers*writes {
		t.Fatalf("got %d writes, want %d", got, writers*writes)
	}
}

func TestLastLine(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"", ""},
		{"only\n", "only"},
		{"first\nIt looks like a container. Nothing was changed.\n\n", "It looks like a container. Nothing was changed."},
	} {
		if got := lastLine(tc.in); got != tc.want {
			t.Errorf("lastLine(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The whole installer used to be the command line of a Windows push, twice
// as long as Windows allows. What is run now must fit cmd.exe.
func TestWindowsPushCommandFitsACommandLine(t *testing.T) {
	if n := len(windowsPushCommand); n > 8191 {
		t.Errorf("the push command is %d characters; cmd.exe takes 8191", n)
	}
}

// Where a PowerShell is installed: the script arrives on stdin unchanged, and
// its exit status is the command's.
func TestWindowsPushCommandRunsTheScriptFromStdin(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("needs pwsh")
	}
	args := strings.Fields(windowsPushCommand)[1:]
	cmd := exec.Command(pwsh, args...)
	script := "# long enough for several reads\n" + strings.Repeat("# 'quoted' \"text\" $(no) é\n", 3000) + "Write-Host 'ran é'\nexit 7\n"
	cmd.Stdin = strings.NewReader(base64.StdEncoding.EncodeToString([]byte(script)) + "\n")
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 || !strings.Contains(string(out), "ran é") {
		t.Errorf("got %v, output %q; want exit status 7 and the script's output", err, out)
	}
}
