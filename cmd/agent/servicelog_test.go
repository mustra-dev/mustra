package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The log was rotated only when the agent started, so one that ran for months
// filled the system drive.
func TestServiceLogIsBoundedWhileTheAgentRuns(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	l, err := openServiceLog(path, 1000)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { l.f.Close() }()
	line := strings.Repeat("x", 99) + "\n"
	for range 55 {
		if _, err := l.Write([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.Write([]byte("the last line\n")); err != nil {
		t.Fatal(err)
	}
	now, err := os.ReadFile(path)
	if err != nil || len(now) > 1000 || !strings.HasSuffix(string(now), "the last line\n") {
		t.Errorf("the log holds %d bytes, %v; want at most 1000 and the last line", len(now), err)
	}
	old, err := os.ReadFile(path + ".1")
	if err != nil || len(old) != 1000 {
		t.Errorf("the log before it holds %d bytes, %v; want 1000", len(old), err)
	}
}

// What the run before left is kept, and a log that cannot be set aside is
// written on rather than lost.
func TestServiceLogThatCannotBeSetAside(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.log")
	// A directory with something in it is not replaced by a file.
	if err := os.MkdirAll(filepath.Join(path+".1", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("before\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := openServiceLog(path, 20)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { l.f.Close() }()
	for range 5 {
		if _, err := l.Write([]byte("0123456789\n")); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(path)
	if want := "before\n" + strings.Repeat("0123456789\n", 5); err != nil || string(got) != want {
		t.Errorf("got %q, %v; want %q", got, err, want)
	}
}
