//go:build linux

package agent

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/sigma"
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
	if l.channel != sigma.Auditd {
		l.followSyslog(ctx)
		return
	}
	path := auditLogPath()
	missing := errors.New("there is no " + path + ": auditd is not installed, or has not run")
	join := &auditJoiner{types: l.rules.ids, handle: func(rec auditRecord) { l.see(ctx, rec.At, rec.Fields) }}
	followFile(ctx, l.r.agent.logger, func(string) string { return path }, func(_, line string) { join.add(line, time.Now()) }, func(err error) {
		l.state(ctx, orMissing(err, missing))
		join.flush(time.Now())
	})
}

// followFile reads the lines added to a text log. where is asked before each
// look which one to read, given the one read now, and answers "" while there
// is none. looked is called after each look, with what was wrong.
func followFile(ctx context.Context, logger *slog.Logger, where func(now string) string, handle func(path, line string), looked func(error)) {
	t := &tail{}
	t.skipped = func() {
		logger.Warn("the log grows faster than it is read; skipped to its end", "path", t.path)
	}
	defer t.close()
	tick := time.NewTicker(auditPoll)
	defer tick.Stop()
	for {
		if path := where(t.path); path != t.path {
			if t.path != "" {
				// What the old one got since the last look, and all of the
				// new one, which was not there then.
				_ = t.read(auditPerPoll, func(line string) { handle(t.path, line) })
				t.started = true
			}
			t.close()
			t.path = path
		}
		err := os.ErrNotExist
		if t.path != "" {
			err = t.read(auditPerPoll, func(line string) { handle(t.path, line) })
		} else {
			// A log that appears later is new from its first line on.
			t.started = true
		}
		looked(err)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func orMissing(err, missing error) error {
	if errors.Is(err, os.ErrNotExist) {
		return missing
	}
	return err
}

// journald gives the path of journalctl, or "" where journald does not run.
func journald() string {
	if _, err := os.Stat("/run/systemd/journal/socket"); err != nil {
		return ""
	}
	bin, _ := exec.LookPath("journalctl")
	return bin
}

// followSyslog reads the journal, or the text files where journald does not
// run. A distribution that has both writes the same to each.
func (l *logReader) followSyslog(ctx context.Context) {
	own := strconv.Itoa(os.Getpid())
	see := func(e syslogEntry, whole bool) {
		// What the agent itself logs can quote a match, which would match
		// again.
		if e.PID != own && e.inService(l.channel, whole) {
			l.see(ctx, e.At, e.fields())
		}
	}
	if bin := journald(); bin != "" {
		l.followJournal(ctx, bin, func(e syslogEntry) { see(e, false) })
		return
	}
	files := syslogFiles(l.channel)
	missing := errors.New("journald does not run here, and there is none of " + strings.Join(files, ", "))
	followFile(ctx, l.r.agent.logger, func(now string) string { return firstFile(files, now) }, func(path, line string) {
		if e, ok := parseSyslogLine(line, time.Now()); ok {
			see(e, strings.HasSuffix(path, "/auth.log") || strings.HasSuffix(path, "/secure"))
		}
	}, func(err error) { l.state(ctx, orMissing(err, missing)) })
}

// syslogFiles are the text logs a service can be in, the most specific
// first: Debian's name, Red Hat's, and the one file of small systems.
func syslogFiles(service string) []string {
	general := []string{"/var/log/syslog", "/var/log/messages"}
	switch service {
	case sigma.Auth, sigma.Sshd, sigma.Sudo:
		return append([]string{"/var/log/auth.log", "/var/log/secure"}, general...)
	case sigma.Cron:
		return append([]string{"/var/log/cron.log", "/var/log/cron"}, general...)
	}
	return general
}

// firstFile is the first of paths that is there, or now if none before it is:
// while a log is being rotated a less specific one does not replace it.
func firstFile(paths []string, now string) string {
	for _, p := range paths {
		if p == now {
			break
		}
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return now
}

// journalMatches has journalctl choose the entries, so that a rule about a
// quiet service costs nothing on a busy system. Values of one field are
// alternatives.
func journalMatches(service string) []string {
	var out []string
	if service == sigma.Auth {
		return []string{"SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"}
	}
	for _, p := range syslogPrograms[service] {
		out = append(out, "SYSLOG_IDENTIFIER="+p)
	}
	return out
}

const journalRetry = 10 * time.Second

// followJournal runs journalctl for as long as the rules hold, again if it
// ends, from the entry after the last one it gave.
func (l *logReader) followJournal(ctx context.Context, bin string, handle func(syslogEntry)) {
	cursor := ""
	for ctx.Err() == nil {
		args := []string{"--quiet", "--no-pager", "--all", "--follow", "--output=json"}
		if cursor != "" {
			args = append(args, "--no-tail", "--after-cursor="+cursor)
		} else {
			args = append(args, "--lines=0")
		}
		started := time.Now()
		// Still running after a moment, it has opened the journal.
		fine := time.AfterFunc(3*time.Second, func() { l.state(ctx, nil) })
		last, err := journalLines(ctx, bin, append(args, journalMatches(l.channel)...), handle)
		fine.Stop()
		switch {
		case last != "":
			cursor = last
		case time.Since(started) < 3*time.Second:
			cursor = "" // perhaps it is what journalctl did not like
			l.state(ctx, err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(journalRetry):
		}
	}
}

// journalMaxEntry is more than journald takes from syslog; a program can log
// larger entries directly, which are left out.
const journalMaxEntry = 1 << 20

// journalLines hands on what journalctl prints until it ends, and returns
// the cursor of the last entry.
func journalLines(ctx context.Context, bin string, args []string, handle func(syslogEntry)) (cursor string, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = append(os.Environ(), "LC_ALL=C")
	said := &headWriter{room: 300}
	cmd.Stderr = said
	out, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	r := bufio.NewReaderSize(out, 64<<10)
	var part []byte
	long := false
	for {
		chunk, rerr := r.ReadSlice('\n')
		if !long && len(part)+len(chunk) > journalMaxEntry {
			part, long = nil, true
		}
		if !long {
			part = append(part, chunk...)
		}
		if errors.Is(rerr, bufio.ErrBufferFull) {
			continue
		}
		if rerr != nil {
			break
		}
		if !long {
			if e, at, ok := parseJournalEntry(part); ok {
				cursor = at
				handle(e)
			}
		}
		part, long = part[:0], false
	}
	err = cmd.Wait()
	if text := strings.TrimSpace(said.String()); text != "" {
		err = errors.New("journalctl: " + text)
	} else if err == nil {
		err = errors.New("journalctl ended")
	}
	return cursor, err
}

// headWriter keeps the start of what is written to it.
type headWriter struct {
	strings.Builder
	room int
}

func (w *headWriter) Write(p []byte) (int, error) {
	keep := min(len(p), w.room)
	w.room -= keep
	w.Builder.Write(p[:keep])
	return len(p), nil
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
