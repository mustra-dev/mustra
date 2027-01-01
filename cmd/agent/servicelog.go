package main

import (
	"os"
	"sync"
)

// maxServiceLog is the size at which the agent's log file is set aside. A
// service runs unattended for months; an unbounded log on the system drive is
// its own outage.
const maxServiceLog = 10 << 20

// serviceLog is the agent's log file where the service manager keeps none
// (Windows; launchedLog is for those that keep one without a limit). It keeps one older file beside it, and rotates while the agent
// runs: one that stays up never opens its log again.
type serviceLog struct {
	path string
	max  int64

	mu   sync.Mutex
	f    *os.File
	size int64
	// next is the size at which to rotate.
	next int64
}

func openServiceLog(path string, limit int64) (*serviceLog, error) {
	l := &serviceLog{path: path, max: limit, next: limit}
	return l, l.open()
}

func (l *serviceLog) open() error {
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	l.f, l.size = f, 0
	if fi, err := f.Stat(); err == nil {
		l.size = fi.Size()
	}
	return nil
}

func (l *serviceLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f != nil && l.size > 0 && l.size+int64(len(p)) > l.next {
		l.f.Close() // Windows renames no file that is open
		l.f = nil
		l.next = l.max
		if os.Rename(l.path, l.path+".1") != nil {
			// Somebody has it open. Tried at every line, it would be closed
			// and opened as often.
			l.next = l.size + l.max/10
		}
	}
	if l.f == nil {
		if err := l.open(); err != nil {
			return 0, err
		}
	}
	n, err := l.f.Write(p)
	l.size += int64(n)
	return n, err
}
