//go:build !windows

package main

import (
	"io"
	"io/fs"
	"os"
	"runtime"
	"sync"

	"golang.org/x/sys/unix"
)

// launcherLog is where launchd, OpenRC and FreeBSD's daemon(8) put the agent's
// output (internal/server/deploy.go). None of them limits it.
const launcherLog = "/var/log/mustra-agent.log"

// standardOutput is where the agent logs: its output, and when a launcher
// writes that to a file, a file that stays bounded.
func standardOutput() io.Writer {
	if writesTo(os.Stdout, launcherLog) {
		return &launchedLog{out: os.Stdout, path: launcherLog, max: maxServiceLog}
	}
	return os.Stdout
}

// writesTo reports whether what out is given ends up in the file at path.
func writesTo(out *os.File, path string) bool {
	log, err := os.Stat(path)
	if err != nil || !log.Mode().IsRegular() {
		return false
	}
	st, err := out.Stat()
	if err != nil {
		return false
	}
	if os.SameFile(st, log) {
		// A writer that keeps its own place in the file would fill what was
		// emptied with zeros again. The launchers open it for appending; this
		// is for the one that one day does not.
		flags, err := unix.FcntlInt(out.Fd(), unix.F_GETFL, 0)
		if err == nil && flags&unix.O_APPEND == 0 {
			_, err = unix.FcntlInt(out.Fd(), unix.F_SETFL, flags|unix.O_APPEND)
		}
		return err == nil
	}
	// daemon(8) reads the agent's output from a pipe and appends it.
	exe, err := os.Executable()
	return err == nil && runtime.GOOS == "freebsd" && st.Mode()&fs.ModeNamedPipe != 0 && exe == "/opt/mustra-agent/mustra-agent"
}

// launchedLog bounds a log file that the launcher holds open. Renaming it would
// not help, as the launcher goes on writing to the renamed one, so the file is
// copied aside and emptied.
type launchedLog struct {
	out  io.Writer
	path string
	max  int64

	mu sync.Mutex
	// wait is the size under which not to try again after a failure.
	wait int64
}

func (l *launchedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// Asked each time: what the agent's own children print goes there too.
	if fi, err := os.Stat(l.path); err == nil && fi.Size() > max(l.max, l.wait) {
		l.wait = 0
		if setAside(l.path) != nil {
			l.wait = fi.Size() + l.max/10
		}
	}
	return l.out.Write(p)
}

func setAside(path string) error {
	from, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer from.Close()
	old := path + ".1"
	_ = os.Remove(old)
	to, err := os.OpenFile(old, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = io.Copy(to, from)
	if ce := to.Close(); err == nil {
		err = ce
	}
	if err != nil {
		_ = os.Remove(old)
		return err
	}
	return from.Truncate(0)
}

// removeOldLog is for the uninstaller, which knows the log itself only.
func removeOldLog() { _ = os.Remove(launcherLog + ".1") }
