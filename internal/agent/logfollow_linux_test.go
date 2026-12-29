//go:build linux

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
