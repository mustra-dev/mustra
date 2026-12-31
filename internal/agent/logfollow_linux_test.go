//go:build linux

package agent

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/sigma"
)

func TestTailFollowsRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	add := func(s string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(s); err != nil {
			t.Fatal(err)
		}
	}
	tl := &tail{path: path}
	defer tl.close()
	see := func(want ...string) {
		t.Helper()
		var got []string
		for range 3 { // a rotated file takes another look
			if err := tl.read(auditPerPoll, func(l string) { got = append(got, l) }); err != nil {
				t.Fatal(err)
			}
		}
		if !slices.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
	add("history\n")
	see()
	add("one\ntw")
	see("one")
	add("o\n" + strings.Repeat("x", auditMaxLine+100) + "\nthree\n")
	see("two", "three")
	add("last of the old\n")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	see("last of the old")
	add("first of the new\n")
	see("first of the new")
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	add("anew\n")
	see("anew")
}

func TestTailWaitsForTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	tl := &tail{path: path}
	defer tl.close()
	var got []string
	read := func() error { return tl.read(auditPerPoll, func(l string) { got = append(got, l) }) }
	if err := read(); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := read(); err != nil || !slices.Equal(got, []string{"first"}) {
		t.Errorf("%v %v", got, err)
	}
}

// journalctl is stood in for by a script: what it prints, how it ends, and
// that the next one goes on after the last entry.
func TestJournalLines(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "journalctl")
	script := func(s string) {
		t.Helper()
		if err := os.WriteFile(bin, []byte("#!/bin/sh\n"+s), 0o700); err != nil { //nolint:gosec // a test script
			t.Fatal(err)
		}
	}
	entry := func(cursor, msg string) string {
		return `{"__CURSOR":"` + cursor + `","__REALTIME_TIMESTAMP":"1","MESSAGE":"` + msg + `"}`
	}
	script("cat <<'X'\n" + entry("c1", "one") + "\nnot json\n" + entry("big", strings.Repeat("x", journalMaxEntry)) + "\n" + entry("c2", "two") + "\nX\n")
	var got []string
	cursor, err := journalLines(t.Context(), bin, nil, func(e syslogEntry) { got = append(got, e.Message) })
	if cursor != "c2" || !slices.Equal(got, []string{"one", "two"}) || err == nil || err.Error() != "journalctl ended" {
		t.Errorf("%q %d %v", cursor, len(got), err)
	}
	script("echo 'Failed to open the journal' >&2; exit 1\n")
	if _, err := journalLines(t.Context(), bin, nil, nil); err == nil || err.Error() != "journalctl: Failed to open the journal" {
		t.Error(err)
	}
	// It follows until the rules change, and must not outlive them.
	script("exec sleep 60\n")
	ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer cancel()
	began := time.Now()
	if _, _ = journalLines(ctx, bin, nil, nil); time.Since(began) > 10*time.Second {
		t.Error("it was not stopped")
	}
}

func TestJournalMatches(t *testing.T) {
	for service, want := range map[string][]string{
		sigma.Auth: {"SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"}, sigma.Sudo: {"SYSLOG_IDENTIFIER=sudo"}, sigma.Syslog: nil,
	} {
		if got := journalMatches(service); !slices.Equal(got, want) {
			t.Errorf("%s: %v", service, got)
		}
	}
}

// rsyslog makes auth.log with the first sign-in, which can be long after the
// agent started on a system whose syslog has been there from the start.
func TestFollowFileMovesToTheLogOfTheService(t *testing.T) {
	dir := t.TempDir()
	general, own := filepath.Join(dir, "syslog"), filepath.Join(dir, "auth.log")
	files := []string{own, general}
	add := func(path, text string) {
		t.Helper()
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
	}
	add(general, "before\n")
	var got []string
	step := 0
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	followFile(ctx, slog.Default(), func(now string) string { return firstFile(files, now) }, func(path, line string) {
		got = append(got, filepath.Base(path)+" "+line)
	}, func(error) {
		step++
		switch step {
		case 1:
			add(general, "general\n")
			add(own, "first\n")
		case 2:
			add(own, "second\n")
		case 3: // while it is rotated, the general one is no replacement
			if err := os.Rename(own, own+".1"); err != nil {
				t.Error(err)
			}
			add(general, "not this\n")
		case 5:
			add(own, "third\n")
		case 7:
			cancel()
		}
	})
	if want := []string{"syslog general", "auth.log first", "auth.log second", "auth.log third"}; !slices.Equal(got, want) {
		t.Errorf("read %q, want %q", got, want)
	}
}
