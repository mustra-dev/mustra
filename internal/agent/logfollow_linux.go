//go:build linux

package agent

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"time"
)

const recorderOS = "linux"

const (
	auditPoll = time.Second
	// auditPerPoll is how much of the log one look reads; a log that grows
	// faster for long has its middle skipped once it is auditBehind ahead.
	auditPerPoll = 4 << 20
	auditBehind  = 64 << 20
	auditMaxLine = 64 << 10
)

// auditLogPath is where auditd writes, by its own configuration.
func auditLogPath() string {
	path := "/var/log/audit/audit.log"
	raw, err := os.ReadFile("/etc/audit/auditd.conf")
	if err != nil {
		return path
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "log_file" && strings.HasPrefix(strings.TrimSpace(v), "/") {
			path = strings.TrimSpace(v)
		}
	}
	return path
}

func (l *logReader) follow(ctx context.Context) {
	t := &tail{path: auditLogPath(), skipped: func() {
		l.r.agent.logger.Warn("the audit log grows faster than it is read; skipped to its end")
	}}
	defer t.close()
	tick := time.NewTicker(auditPoll)
	defer tick.Stop()
	for {
		err := t.read(auditPerPoll, func(line string) {
			if rec, ok := parseAuditRecord(line, l.rules.ids); ok {
				l.see(ctx, rec.At, rec.Fields)
			}
		})
		if errors.Is(err, os.ErrNotExist) {
			err = errors.New("there is no " + t.path + ": auditd is not installed, or has not run")
		}
		l.state(ctx, err)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// tail reads what is added to a file that is rotated by renaming it.
type tail struct {
	path    string
	skipped func()

	f       *os.File
	r       *bufio.Reader
	at      int64
	part    []byte // the start of a line that is not complete
	long    bool   // the line is too long and is left out
	started bool
}

func (t *tail) close() {
	if t.f != nil {
		t.f.Close()
		t.f = nil
	}
}

func (t *tail) open() error {
	f, err := os.Open(t.path)
	if err != nil {
		t.started = t.started || errors.Is(err, os.ErrNotExist)
		return err
	}
	t.f, t.at, t.part, t.long = f, 0, nil, false
	// What was written before the rules came is history; a file that takes
	// the place of one that was followed is read from its start.
	if !t.started {
		if t.at, err = f.Seek(0, io.SeekEnd); err != nil {
			t.close()
			return err
		}
	}
	t.started = true
	t.r = bufio.NewReaderSize(f, 64<<10)
	return nil
}

// read hands each complete line that was added to handle, up to a number of
// bytes.
func (t *tail) read(most int, handle func(string)) error {
	if t.f == nil {
		if err := t.open(); err != nil {
			return err
		}
	}
	if st, err := t.f.Stat(); err == nil {
		switch {
		case st.Size() < t.at: // truncated in place
			if _, err := t.f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			t.at, t.part, t.long = 0, nil, false
			t.r.Reset(t.f)
		case st.Size()-t.at > auditBehind:
			at, err := t.f.Seek(0, io.SeekEnd)
			if err != nil {
				return err
			}
			// The rest of the line it lands in is no record.
			t.at, t.part, t.long = at, nil, true
			t.r.Reset(t.f)
			if t.skipped != nil {
				t.skipped()
			}
		}
	}
	for n := 0; n < most; {
		chunk, err := t.r.ReadSlice('\n')
		n += len(chunk)
		t.at += int64(len(chunk))
		if !t.long && len(t.part)+len(chunk) > auditMaxLine {
			t.part, t.long = nil, true
		}
		if !t.long {
			t.part = append(t.part, chunk...)
		}
		switch {
		case err == nil:
			if !t.long {
				handle(strings.TrimRight(string(t.part), "\r\n"))
			}
			t.part, t.long = t.part[:0], false
		case errors.Is(err, bufio.ErrBufferFull):
		case errors.Is(err, io.EOF):
			return t.rotated()
		default:
			t.close()
			return err
		}
	}
	return nil
}

// rotated, at the end of the file, moves on to the one that has taken its
// place. It is read from the next time on.
func (t *tail) rotated() error {
	own, err := t.f.Stat()
	if err != nil {
		t.close()
		return err
	}
	now, err := os.Stat(t.path)
	if errors.Is(err, os.ErrNotExist) || err == nil && os.SameFile(own, now) {
		return nil
	}
	if err != nil {
		return err
	}
	// Whatever was still written to the old file before it was renamed.
	if own.Size() > t.at {
		return nil
	}
	t.close()
	return nil
}
