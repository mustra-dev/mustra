//go:build !windows

package agent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// within fails the test when what it runs does not come back.
func within(t *testing.T, what string, run func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); run() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not end", what)
	}
}

// A path that is checked can belong to a user of the endpoint, who can put a
// pipe there or a link to a file that never ends or never answers. The agent
// runs these checks one after the other, so one that hangs stops them all.
func TestCheckedPathsCannotHoldTheAgentUp(t *testing.T) {
	dir := t.TempDir()
	pipe, sub := filepath.Join(dir, "pipe"), filepath.Join(dir, "sub")
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	link := func(name, to string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.Symlink(to, p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write := func(path, text string) string {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	conf := write(filepath.Join(dir, "conf"), "Enabled yes\n")
	write(filepath.Join(sub, "conf"), "Enabled yes\n")
	big := write(filepath.Join(dir, "big"), "Enabled yes\n")
	if err := os.Truncate(big, maxIntegrityBytes+1); err != nil {
		t.Fatal(err)
	}

	rules := map[string]string{
		"f:" + pipe + " -> r:x":                                   "unknown",
		"not f:" + pipe + " -> r:x":                               "unknown",
		"f:" + pipe:                                               "pass",
		"f:" + link("to-pipe", pipe) + " -> r:x":                  "unknown",
		"f:" + link("to-tty", "/dev/tty") + " -> r:x":             "unknown",
		"f:" + big + " -> r:^Enabled yes":                         "unknown",
		"f:" + link("to-conf", conf) + " -> r:^Enabled yes":       "pass",
		"f:" + link("to-sub", sub) + "/conf -> r:^Enabled yes":    "pass",
		"f:" + link("masked", "/dev/null") + " -> r:^Enabled yes": "fail",
		"not f:" + dir + "/masked -> r:^Enabled yes":              "pass",
		"f:" + dir + "/gone -> r:x":                               "fail",
		"d:" + dir + " -> r:^(pipe|to-pipe|to-tty)$ -> r:Enabled": "fail",
		"d:" + dir + " -> r:conf -> r:^Enabled yes":               "pass",
	}
	if runtime.GOOS == "linux" {
		rules["f:"+link("to-proc", "/proc/version")+" -> r:Linux"] = "unknown"
		rules["f:"+link("to-link", dir+"/to-proc")+" -> r:Linux"] = "unknown"
		rules["f:/proc/version -> r:Linux"] = "pass"
		rules["f:/proc/self/root"+conf+" -> r:^Enabled yes"] = "pass"
		rules["f:"+link("mtab", "/proc/self/mounts")+" -> r:/"] = "pass"
		rules["d:"+dir+" -> r:^to-proc$ -> r:Linux"] = "unknown"
	}
	for rule, want := range rules {
		within(t, rule, func() {
			ok, known := evaluateRule(context.Background(), rule)
			got := "fail"
			if !known {
				got = "unknown"
			} else if ok {
				got = "pass"
			}
			if got != want {
				t.Errorf("%s: %s, want %s", rule, got, want)
			}
			_ = unreadablePath(rule)
		})
	}

	within(t, "hashing", func() {
		if _, err := hashFile(pipe); err == nil {
			t.Error("a pipe was hashed")
		}
		if _, err := hashFile(big); err == nil {
			t.Error("a file that outgrew the limit was hashed")
		}
		if sum, err := hashFile(filepath.Join(dir, "to-conf")); err != nil || sum == "" {
			t.Errorf("a link to a file: %q %v", sum, err)
		}
		if f, ok := describeIntegrityFileOpt(filepath.Join(dir, "to-conf"), true); !ok || f.Hash == "" {
			t.Errorf("a link that is followed: %+v", f)
		}
		if runtime.GOOS == "linux" {
			if f, ok := describeIntegrityFileOpt(filepath.Join(dir, "to-proc"), true); !ok || f.Hash != "" {
				t.Errorf("a link into /proc: %+v", f)
			}
		}
	})
}
