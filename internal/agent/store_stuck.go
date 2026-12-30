package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// On macOS an agent that was told to stop can hang in the kernel while it
// exits. No signal ends it, and it keeps the lock on the database until the
// Mac restarts, so every agent started after it failed to open the database.
// Such a process runs no code of its own any more: nothing writes to the
// file, and a copy of it is safe to continue on.

// psState returns the state and command that ps reports for a process.
var psState = func(pid int) (stat, command string) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ps", "-o", "stat=,command=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return "", ""
	}
	stat, command, _ = strings.Cut(strings.TrimSpace(string(out)), " ")
	return stat, strings.TrimSpace(command)
}

// openStoreOrCopy opens the database, and continues on a copy of it when an
// agent stuck in its exit holds the lock.
func openStoreOrCopy(path string, logger *slog.Logger) (*Store, error) {
	store, err := OpenStore(path)
	if !errors.Is(err, bolt.ErrTimeout) || runtime.GOOS != "darwin" {
		return store, err
	}
	return openStoreCopy(path, err, logger)
}

func openStoreCopy(path string, locked error, logger *slog.Logger) (*Store, error) {
	// Every agent writes its PID right after it has opened the database, so
	// this is the one that holds it.
	pid := readPID(filepath.Join(filepath.Dir(path), agentPIDFile))
	if pid <= 1 || pid == os.Getpid() {
		return nil, locked
	}
	stat, command := psState(pid)
	if !exitingAgent(stat, command) {
		return nil, locked
	}
	tmp := path + ".copy"
	if err := copyStore(path, tmp); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("%w; process %d holds it and hangs while exiting, and the database could not be copied: %v", locked, pid, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("%w; process %d holds it and hangs while exiting, and its copy could not be put in place: %v", locked, pid, err)
	}
	logger.Warn("an earlier agent hangs while exiting and keeps the database locked; continuing on a copy. The process goes away when this computer restarts",
		"pid", pid, "state", stat)
	return OpenStore(path)
}

// exitingAgent is whether ps describes an agent that is exiting: state E,
// which macOS shows with the name in parentheses instead of the command line.
func exitingAgent(stat, command string) bool {
	return strings.Contains(stat, "E") && strings.Contains(command, "mustra-agent")
}

// copyStore copies the database and checks that the copy opens and is sound.
func copyStore(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	_ = os.Remove(dst)
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err := errors.Join(err, out.Sync(), out.Close()); err != nil {
		return err
	}
	db, err := bolt.Open(dst, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return err
	}
	defer db.Close()
	return db.View(func(tx *bolt.Tx) error {
		var first error
		for err := range tx.Check() {
			if first == nil {
				first = err
			}
		}
		return first
	})
}

func readPID(path string) int {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid
}
