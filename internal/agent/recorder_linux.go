//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/sigma"
)

// Linux: logons from the journal. sshd, login, su and sudo all log through
// it on every systemd distribution (elsewhere to a text log), and journalctl's cursor makes "only
// what is new since last time" exact rather than time-window guesswork.
// No registry; no DNS without eBPF.
func startRecorderPlatform(ctx context.Context, r *recorder) {
	if journald() == "" {
		go r.textLogons(ctx)
		return
	}
	r.setSource("logon", "journal")
	go r.journalLogons(ctx)
}

// textLogons reads the sign-ins from the text log where journald does not
// run, such as on Alpine. The programs log the same messages there.
func (r *recorder) textLogons(ctx context.Context) {
	r.followLogons(ctx, syslogFiles(sigma.Auth))
}

func (r *recorder) followLogons(ctx context.Context, files []string) {
	path := ""
	where := func(now string) string { path = firstFile(files, now); return path }
	followFile(ctx, r.agent.logger, where, func(_, line string) {
		e, ok := parseSyslogLine(line, time.Now())
		if !ok {
			return
		}
		if ev, ok := logonFromJournal(e.Program, e.Message); ok {
			r.emit(ev)
		}
	}, func(err error) {
		if err == nil {
			r.setSource("logon", path)
		}
	})
}

var (
	pamOpened = regexp.MustCompile(`session opened for user (\S+?)(?:\(uid=\d+\))? by (\S+)?`)
	// A refused command is logged with its COMMAND as well, after the reason:
	// "alice : 3 incorrect password attempts ; TTY=pts/0 ; ... ; COMMAND=/bin/ls".
	// The parts of one that ran are all NAME=value.
	sudoRefused = regexp.MustCompile(`^\s*(\S+) : ([^;=]+?) ; .*?COMMAND=(.*)$`)
	sudoCommand = regexp.MustCompile(`^\s*(\S+) : .*COMMAND=(.*)$`)
)

func (r *recorder) journalLogons(ctx context.Context) {
	cursor := ""
	tick := time.NewTicker(recorderPollInterval)
	defer tick.Stop()
	// One buffer for the life of the loop: a fresh megabyte every 5 seconds
	// was a quarter of an idle agent's allocations (#50).
	buf := make([]byte, 64<<10)
	for {
		args := []string{"-o", "json", "-q", "--no-pager", "_COMM=sudo", "_COMM=su", "_COMM=login"}
		// Since OpenSSH 9.8 a process of another name answers each connection.
		for _, p := range syslogPrograms[sigma.Sshd] {
			args = append(args, "_COMM="+p)
		}
		if cursor == "" {
			args = append(args, "--since", "-10s")
		} else {
			args = append(args, "--after-cursor="+cursor)
		}
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		out, err := exec.CommandContext(cctx, "journalctl", args...).Output()
		cancel()
		if err == nil {
			sc := bufio.NewScanner(bytes.NewReader(out))
			sc.Buffer(buf, 1<<20)
			for sc.Scan() {
				var entry struct {
					Cursor  string          `json:"__CURSOR"`
					Comm    string          `json:"_COMM"`
					Message json.RawMessage `json:"MESSAGE"`
				}
				if json.Unmarshal(sc.Bytes(), &entry) != nil {
					continue
				}
				cursor = entry.Cursor
				// journalText, because a control character in the message makes
				// it a list of bytes: with one in its arguments, a sudo
				// command was not recorded.
				if ev, ok := logonFromJournal(entry.Comm, journalText(entry.Message)); ok {
					r.emit(ev)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func logonFromJournal(comm, msg string) (proto.RecorderEvent, bool) {
	ev := proto.RecorderEvent{Kind: "logon"}
	if slices.Contains(syslogPrograms[sigma.Sshd], comm) {
		comm = "sshd"
	}
	ev.Process = comm
	switch comm {
	case "sshd":
		f := syslogEntry{Program: comm, Message: msg}.fields()
		user, from, method := f["user"], f["src_ip"], f["auth_method"]
		ev.User, ev.Source, ev.LogonType = user, from, "ssh-"+method
		switch {
		case from == "":
		case strings.HasPrefix(msg, "Accepted "):
			ev.Op = "success"
			ev.Summary = "ssh " + user + " from " + from + " (" + method + ")"
			return ev, true
		case strings.HasPrefix(msg, "Failed "):
			ev.Op, ev.Reason = "failure", "failed "+method
			ev.Summary = "ssh failure for " + user + " from " + from
			return ev, true
		case strings.HasPrefix(msg, "Invalid user "):
			ev.Op, ev.LogonType, ev.Reason = "failure", "ssh", "invalid user"
			ev.Summary = "ssh invalid user " + user + " from " + from
			return ev, true
		}
	case "sudo":
		if m := sudoRefused.FindStringSubmatch(msg); m != nil {
			ev.Op, ev.User, ev.LogonType, ev.Source, ev.Reason = "failure", m[1], "sudo", "local", m[2]
			if strings.Contains(m[2], "incorrect password attempt") {
				ev.Reason = "bad password"
			}
			ev.Summary = "sudo failure by " + m[1] + ": " + strings.TrimSpace(m[3])
			return ev, true
		}
		if m := sudoCommand.FindStringSubmatch(msg); m != nil {
			ev.Op, ev.User, ev.LogonType, ev.Source = "success", m[1], "sudo", "local"
			ev.Summary = "sudo by " + m[1] + ": " + strings.TrimSpace(m[2])
			return ev, true
		}
		if strings.Contains(msg, "incorrect password attempt") || strings.Contains(msg, "authentication failure") {
			user := ""
			if i := strings.Index(msg, " : "); i > 0 {
				user = strings.TrimSpace(msg[:i])
			}
			ev.Op, ev.User, ev.LogonType, ev.Source, ev.Reason = "failure", user, "sudo", "local", "bad password"
			ev.Summary = "sudo failure by " + user
			return ev, true
		}
	case "su", "login":
		if m := pamOpened.FindStringSubmatch(msg); m != nil {
			ev.Op, ev.User, ev.LogonType, ev.Source = "success", m[1], comm, "local"
			ev.Summary = comm + " session for " + m[1]
			if len(m) > 2 && m[2] != "" {
				ev.Summary += " by " + m[2]
			}
			return ev, true
		}
		if strings.Contains(msg, "FAILED") || strings.Contains(msg, "authentication failure") {
			ev.Op, ev.LogonType, ev.Source, ev.Reason = "failure", comm, "local", "authentication failure"
			ev.Summary = comm + " authentication failure"
			return ev, true
		}
	}
	return ev, false
}
