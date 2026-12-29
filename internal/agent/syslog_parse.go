package agent

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/sigma"
)

// The Linux system log for Sigma rules: one entry of the systemd journal, or
// one line of a text file, as named fields.

type syslogEntry struct {
	At       time.Time
	Host     string
	Program  string
	PID      string
	Facility string // by name; empty when the source does not say
	Priority string
	Unit     string
	Message  string
}

// syslogPrograms are the programs behind each service that is one or a few
// of them. A service missing here is chosen in other ways (inService).
var syslogPrograms = map[string][]string{
	sigma.Clamav: {"clamd", "freshclam"},
	sigma.Cron:   {"CRON", "CROND", "cron", "crond", "anacron", "crontab", "/USR/SBIN/CRON"},
	sigma.Sshd:   {"sshd", "sshd-session", "sshd-auth"},
	sigma.Sudo:   {"sudo"},
	sigma.Vsftpd: {"vsftpd"},
}

// authPrograms stand for the auth facilities in text files, whose lines do
// not name a facility.
var authPrograms = []string{"sshd", "sshd-session", "sshd-auth", "sudo", "su", "login", "passwd", "chpasswd", "useradd", "userdel", "usermod",
	"groupadd", "groupdel", "groupmod", "systemd-logind", "polkitd", "pkexec"}

// inService says whether an entry belongs to a logsource service. whole is
// for a file that holds nothing but the service.
func (e syslogEntry) inService(service string, whole bool) bool {
	if progs, ok := syslogPrograms[service]; ok {
		return slices.Contains(progs, e.Program)
	}
	if service != sigma.Auth || whole {
		return true
	}
	if e.Facility != "" {
		return e.Facility == "auth" || e.Facility == "authpriv"
	}
	return slices.Contains(authPrograms, e.Program)
}

var syslogFacilities = []string{"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv", "ftp"}
var syslogPriorities = []string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}

func syslogName(names []string, number string) string {
	n, err := strconv.ParseUint(number, 10, 8)
	switch {
	case err != nil:
		return ""
	case int(n) < len(names):
		return names[n]
	case n >= 16 && n < 24 && len(names) > 8:
		return "local" + strconv.FormatUint(n-16, 10)
	}
	return ""
}

// parseJournalEntry reads a line of `journalctl -o json`. The second result
// is the cursor of the entry.
func parseJournalEntry(line []byte) (syslogEntry, string, bool) {
	var raw map[string]json.RawMessage
	if json.Unmarshal(line, &raw) != nil {
		return syslogEntry{}, "", false
	}
	get := func(name string) string { return journalText(raw[name]) }
	us, err := strconv.ParseInt(get("__REALTIME_TIMESTAMP"), 10, 64)
	if err != nil {
		return syslogEntry{}, "", false
	}
	e := syslogEntry{At: time.UnixMicro(us).UTC(), Host: get("_HOSTNAME"), Program: get("SYSLOG_IDENTIFIER"), PID: get("_PID"), Unit: get("_SYSTEMD_UNIT"),
		Facility: syslogName(syslogFacilities, get("SYSLOG_FACILITY")), Priority: syslogName(syslogPriorities, get("PRIORITY")), Message: get("MESSAGE")}
	if e.Program == "" {
		e.Program = get("_COMM")
	}
	if e.PID == "" {
		e.PID = get("SYSLOG_PID")
	}
	return e, get("__CURSOR"), true
}

// journalText is a journal field: text, the bytes of something that is not
// plain text, or a list of values, of which the first counts.
func journalText(raw json.RawMessage) string {
	var s string
	if len(raw) == 0 || json.Unmarshal(raw, &s) == nil {
		return s
	}
	var b []uint16 // not []byte, which JSON has as base64
	if json.Unmarshal(raw, &b) == nil {
		out := make([]byte, len(b))
		for i, c := range b {
			out[i] = byte(c & 0xff)
		}
		return strings.ToValidUTF8(string(out), "\uFFFD")
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) == nil && len(list) > 0 && list[0][0] != '[' {
		return journalText(list[0])
	}
	return ""
}

// syslogLine is a line as rsyslog, syslog-ng and BusyBox write it, with
// either kind of time. BusyBox adds facility.priority.
var syslogLine = regexp.MustCompile(`^(?:<\d{1,3}>)?(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT[0-9:.,]+(?:Z|[+-]\d\d:?\d\d)) (\S+) (?:([a-z]+\d?)\.([a-z]+) )?([^:\[\s]+)(?:\[(\d+)\])?: ?(.*)$`)

// parseSyslogLine reads a line of a text log. Its time has no year and no
// zone, or none that is better than now: the line has just been written.
func parseSyslogLine(line string, now time.Time) (syslogEntry, bool) {
	m := syslogLine.FindStringSubmatch(line)
	if m == nil {
		return syslogEntry{}, false
	}
	return syslogEntry{At: now, Host: m[1], Facility: m[2], Priority: m[3], Program: m[4], PID: m[5], Message: strings.ToValidUTF8(m[6], "\uFFFD")}, true
}

var (
	// The user name is whatever the other side sent, so the address is the
	// last one of the line: a user called "x from 1.2.3.4 port 5" must not
	// pass for one.
	sshAuth    = regexp.MustCompile(`^(?:Failed|Accepted|Postponed) (\S+) for (?:invalid user )?(.*) from (\S+) port (\d+)(?: ssh2(?:: .*)?)?(?: \[preauth\])?$`)
	sshBadUser = regexp.MustCompile(`^Invalid user (.*) from (\S+?)(?: port (\d+))?$`)
	pamLine    = regexp.MustCompile(`^(pam_\w+)\(([^)]*)\): (.*)$`)
)

// fields are what a rule sees: the parts of the entry, and for sshd, sudo
// and PAM what their messages say.
func (e syslogEntry) fields() map[string]string {
	f := map[string]string{"message": e.Message}
	put := func(k, v string) {
		if _, had := f[k]; !had && v != "" {
			f[k] = v
		}
	}
	put("hostname", e.Host)
	put("program", e.Program)
	put("pid", e.PID)
	put("facility", e.Facility)
	put("priority", e.Priority)
	put("unit", e.Unit)
	msg := strings.TrimSpace(e.Message)
	if m := pamLine.FindStringSubmatch(msg); m != nil {
		put("pam_module", m[1])
		put("pam_service", m[2])
		what, rest, _ := strings.Cut(m[3], ";")
		put("pam_message", strings.TrimSpace(what))
		for _, w := range strings.Fields(rest) {
			if k, v, ok := strings.Cut(w, "="); ok && (k == "user" || k == "rhost" || k == "ruser" || k == "tty") {
				put("pam_"+k, v)
			}
		}
		return f
	}
	switch {
	case slices.Contains(syslogPrograms[sigma.Sshd], e.Program):
		if m := sshAuth.FindStringSubmatch(msg); m != nil {
			put("auth_method", m[1])
			put("user", m[2])
			put("src_ip", m[3])
			put("src_port", m[4])
		} else if m := sshBadUser.FindStringSubmatch(msg); m != nil {
			put("user", m[1])
			put("src_ip", m[2])
			put("src_port", m[3])
		}
	case e.Program == "sudo":
		// "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls"
		who, rest, ok := strings.Cut(msg, " : ")
		if !ok {
			break
		}
		put("user", strings.TrimSpace(who))
		for rest != "" {
			part := ""
			if strings.HasPrefix(rest, "COMMAND=") { // the last, with any text
				part, rest = rest, ""
			} else {
				part, rest, _ = strings.Cut(rest, " ; ")
			}
			if k, v, ok := strings.Cut(part, "="); ok && k != "" && strings.Trim(k, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" {
				put(k, v)
			}
		}
	}
	return f
}
