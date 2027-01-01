//go:build !windows

package main

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// launchd, OpenRC and daemon(8) write the agent's output to a file that nothing
// bounded: an agent that could not reach its server filled the disk over months.
func TestLaunchedLogIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	// The launcher's own handle, which it keeps whatever happens to the name.
	held, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	l := &launchedLog{out: held, path: path, max: 1000}
	line := []byte(strings.Repeat("x", 99) + "\n")
	for range 35 {
		if _, err := l.Write(line); err != nil {
			t.Fatal(err)
		}
	}
	_, _ = l.Write([]byte("last\n"))
	now, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	old, err := os.ReadFile(path + ".1")
	if err != nil {
		t.Fatal(err)
	}
	if len(now) > 1200 || len(old) > 1200 || !bytes.HasSuffix(now, []byte("last\n")) || bytes.Contains(now, []byte{0}) {
		t.Errorf("%d bytes now, %d set aside", len(now), len(old))
	}
	if fi, _ := os.Stat(path + ".1"); fi.Mode().Perm() != 0o600 {
		t.Errorf("the older log has mode %v", fi.Mode())
	}
}

// When there is no room for the copy the log is kept, and not copied at every line.
func TestLaunchedLogThatCannotBeSetAside(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	if err := os.MkdirAll(path+".1/in-the-way", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, 2000), 0o644); err != nil {
		t.Fatal(err)
	}
	l := &launchedLog{out: io.Discard, path: path, max: 1000}
	if n, err := l.Write([]byte("x")); n != 1 || err != nil {
		t.Errorf("%d, %v", n, err)
	}
	if fi, _ := os.Stat(path); fi.Size() != 2000 || l.wait != 2100 {
		t.Errorf("size %d, next at %d", fi.Size(), l.wait)
	}
}

// The file is only touched when it is the one the output goes to, and a handle
// that was not opened for appending is made one.
func TestWritesToTheLaunchersFile(t *testing.T) {
	dir := t.TempDir()
	path, other := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	out, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if writesTo(out, other) || writesTo(out, filepath.Join(dir, "none")) || !writesTo(out, path) {
		t.Error("the wrong file")
	}
	// A child writes through the same handle, as what the agent starts does.
	_, _ = out.WriteString("0123456789")
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("echo", "after")
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		t.Skip(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "after\n" {
		t.Errorf("got %q", got)
	}
}
