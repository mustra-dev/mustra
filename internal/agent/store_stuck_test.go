package agent

import (
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// The incident of issue #218: the agent before hangs while exiting and holds
// the lock for good.
func TestStoreContinuesOnACopyWhenItsHolderHangsWhileExiting(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an open file cannot be replaced there, nor does it need to be")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "mustra-agent.db")
	held, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if err := held.SaveSettings([]byte("kept")); err != nil {
		t.Fatal(err)
	}
	_, locked := OpenStore(path)
	if !errors.Is(locked, bolt.ErrTimeout) {
		t.Fatalf("a second open: %v", locked)
	}
	old := psState
	defer func() { psState = old }()
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const holder = 56082
	pidFile := filepath.Join(dir, agentPIDFile)

	for name, c := range map[string]struct{ pid, stat, command string }{
		"it runs":                  {"56082", "Ss", "/usr/local/bin/mustra-agent --data-dir /var/lib/mustra-agent"},
		"it is gone":               {"56082", "", ""},
		"the number is reused":     {"56082", "?Es", "(sleep)"},
		"no PID was recorded":      {"", "?Es", "(mustra-agent)"},
		"the PID is not a number":  {"x", "?Es", "(mustra-agent)"},
		"the PID is this process'": {strconv.Itoa(os.Getpid()), "?Es", "(mustra-agent)"},
	} {
		_ = os.WriteFile(pidFile, []byte(c.pid), 0o600)
		psState = func(int) (string, string) { return c.stat, c.command }
		if s, err := openStoreCopy(path, locked, logger); !errors.Is(err, bolt.ErrTimeout) {
			t.Errorf("%s: opened a copy (%v)", name, err)
			if s != nil {
				s.Close()
			}
		}
	}

	_ = os.WriteFile(pidFile, []byte(strconv.Itoa(holder)+"\n"), 0o600)
	psState = func(pid int) (string, string) {
		if pid != holder {
			t.Errorf("asked about process %d", pid)
		}
		return "?Es", "(mustra-agent)"
	}
	s, err := openStoreCopy(path, locked, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got, _ := s.LoadSettings(); string(got) != "kept" {
		t.Errorf("settings = %q", got)
	}
	if err := s.SaveSettings([]byte("new")); err != nil {
		t.Error(err)
	}
	if got, _ := held.LoadSettings(); string(got) != "kept" {
		t.Errorf("the file of the old process changed: %q", got)
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", fi, err)
	}
	if _, err := os.Stat(path + ".copy"); err == nil {
		t.Error("the temporary copy stayed")
	}
}

// A copy that is not sound does not replace the database.
func TestStoreCopyIsChecked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mustra-agent.db")
	if err := os.WriteFile(path, make([]byte, 64<<10), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyStore(path, path+".copy"); err == nil {
		t.Error("a file of zeros passed")
	}
}

func TestPSStateReadsThisProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no ps")
	}
	stat, command := psState(os.Getpid())
	if stat == "" || command == "" || exitingAgent(stat, command) {
		t.Errorf("stat %q, command %q", stat, command)
	}
}
