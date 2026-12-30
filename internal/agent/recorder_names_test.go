//go:build !windows

package agent

import (
	"os/exec"
	"testing"
	"time"
)

// The name of a process ID was kept for as long as the endpoint had any
// connection, so for good: a later process with the same ID, or the program a
// wrapper script turned into, was reported under the old name.
func TestRecorderDoesNotKeepProcessNames(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "read x; exec sleep 30")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	pid := int32(cmd.Process.Pid)
	r := &recorder{}
	before := r.processNames([]int32{pid})[pid]
	if before == "" || before == "sleep" {
		t.Fatalf("the shell is called %q", before)
	}
	_, _ = in.Write([]byte("\n"))
	for i := 0; ; i++ {
		if name := r.processNames([]int32{pid})[pid]; name == "sleep" {
			return
		} else if i == 50 {
			t.Fatalf("still called %q", name)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
