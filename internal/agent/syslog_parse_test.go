package agent

import (
	"maps"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/mustra-dev/mustra/internal/sigma"
)

func TestParseJournalEntry(t *testing.T) {
	e, cursor, ok := parseJournalEntry([]byte(`{"__CURSOR":"s=1;i=2","__REALTIME_TIMESTAMP":"1700000000123456","_HOSTNAME":"web1","SYSLOG_IDENTIFIER":"sshd","_PID":"77","SYSLOG_FACILITY":"10","PRIORITY":"6","_SYSTEMD_UNIT":"ssh.service","MESSAGE":"hi"}`))
	want := syslogEntry{At: time.UnixMicro(1700000000123456).UTC(), Host: "web1", Program: "sshd", PID: "77", Facility: "authpriv", Priority: "info", Unit: "ssh.service", Message: "hi"}
	if !ok || cursor != "s=1;i=2" || e != want {
		t.Errorf("%+v %q %v", e, cursor, ok)
	}
	// Bytes that are no text, a field given twice, no identifier, an entry
	// too large to be shown, a local facility.
	e, _, ok = parseJournalEntry([]byte(`{"__REALTIME_TIMESTAMP":"1","_COMM":"app","SYSLOG_FACILITY":"17","PRIORITY":["3","4"],"MESSAGE":[104,105,255,300]}`))
	if !ok || e.Program != "app" || e.Facility != "local1" || e.Priority != "err" || e.Message != "hi\uFFFD," {
		t.Errorf("%+v %v", e, ok)
	}
	if e, _, ok := parseJournalEntry([]byte(`{"__REALTIME_TIMESTAMP":"1","MESSAGE":null,"PRIORITY":"99"}`)); !ok || e.Message != "" || e.Priority != "" {
		t.Errorf("%+v %v", e, ok)
	}
	for _, bad := range []string{``, `{`, `[]`, `{"MESSAGE":"x"}`, `{"__REALTIME_TIMESTAMP":"x"}`} {
		if _, _, ok := parseJournalEntry([]byte(bad)); ok {
			t.Errorf("%q was read", bad)
		}
	}
}

func TestParseSyslogLine(t *testing.T) {
	now := time.Now()
	for line, want := range map[string]syslogEntry{
		`Dec  9 08:00:00 web1 sshd[12]: Invalid user a from 192.0.2.1 port 5`:       {Host: "web1", Program: "sshd", PID: "12", Message: "Invalid user a from 192.0.2.1 port 5"},
		`2026-12-29T08:00:00.123456+01:00 web1 postfix/smtpd[3]: a: b`:              {Host: "web1", Program: "postfix/smtpd", PID: "3", Message: "a: b"},
		`2026-12-29T08:00:00Z web1 kernel: [ 1.0] x`:                                {Host: "web1", Program: "kernel", Message: "[ 1.0] x"},
		`Dec 29 08:00:00 alpine auth.info sshd[12]: Server listening on :: port 22`: {Host: "alpine", Facility: "auth", Priority: "info", Program: "sshd", PID: "12", Message: "Server listening on :: port 22"},
		`Dec 29 08:00:00 alpine cron.info crond[4]: USER root pid 5 cmd run-parts`:  {Host: "alpine", Facility: "cron", Priority: "info", Program: "crond", PID: "4", Message: "USER root pid 5 cmd run-parts"},
	} {
		want.At = now
		if e, ok := parseSyslogLine(line, now); !ok || e != want {
			t.Errorf("%s\n %+v %v", line, e, ok)
		}
	}
	for _, bad := range []string{"", "x", "Dec 29 08:00:00 host --- MARK ---", "\tcontinued line: of something"} {
		if e, ok := parseSyslogLine(bad, now); ok {
			t.Errorf("%q was read as %+v", bad, e)
		}
	}
}

func TestSyslogService(t *testing.T) {
	for _, c := range []struct {
		e       syslogEntry
		service string
		whole   bool
		want    bool
	}{
		{syslogEntry{Program: "sshd-session"}, sigma.Sshd, false, true},
		{syslogEntry{Program: "cron"}, sigma.Sshd, true, false},
		{syslogEntry{Program: "CRON"}, sigma.Cron, false, true},
		{syslogEntry{Program: "app", Facility: "authpriv"}, sigma.Auth, false, true},
		{syslogEntry{Program: "sshd", Facility: "daemon"}, sigma.Auth, false, false},
		{syslogEntry{Program: "sudo"}, sigma.Auth, false, true},
		{syslogEntry{Program: "app"}, sigma.Auth, false, false},
		{syslogEntry{Program: "app"}, sigma.Auth, true, true},
		{syslogEntry{Program: "app"}, sigma.Syslog, false, true},
	} {
		if got := c.e.inService(c.service, c.whole); got != c.want {
			t.Errorf("%+v in %s: %v", c.e, c.service, got)
		}
	}
	for _, s := range sigma.Services {
		if _, ok := syslogPrograms[s.Name]; s.Product == "linux" && !ok && s.Name != sigma.Auditd && s.Name != sigma.Auth && s.Name != sigma.Syslog {
			t.Errorf("no programs for the service %s: it would read the whole log", s.Name)
		}
	}
}

func TestSyslogFields(t *testing.T) {
	for _, c := range []struct {
		program, msg string
		want         map[string]string
	}{
		{"sshd", "Failed password for invalid user bob from 192.0.2.7 port 4022 ssh2", map[string]string{"auth_method": "password", "user": "bob", "src_ip": "192.0.2.7", "src_port": "4022"}},
		{"sshd-session", "Accepted publickey for alice from 2001:db8::1 port 9 ssh2: ED25519 SHA256:x from y", map[string]string{"auth_method": "publickey", "user": "alice", "src_ip": "2001:db8::1", "src_port": "9"}},
		// The name a stranger chose does not move the address.
		{"sshd", "Failed password for invalid user a from 198.51.100.1 port 1 ssh2 from 192.0.2.7 port 4022 ssh2", map[string]string{"auth_method": "password", "user": "a from 198.51.100.1 port 1 ssh2", "src_ip": "192.0.2.7", "src_port": "4022"}},
		{"sshd", "Failed password for invalid user a from 198.51.100.1 port 1 ssh2: x from 192.0.2.7 port 4022 ssh2", map[string]string{"auth_method": "password", "user": "a from 198.51.100.1 port 1 ssh2: x", "src_ip": "192.0.2.7", "src_port": "4022"}},
		{"sshd", "Invalid user  from 192.0.2.7 port 1", map[string]string{"src_ip": "192.0.2.7", "src_port": "1"}},
		{"app", "Invalid user bob from 192.0.2.7 port 1", nil},
		{"sshd", "pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.7  user=root", map[string]string{"pam_module": "pam_unix", "pam_service": "sshd:auth", "pam_message": "authentication failure", "pam_tty": "ssh", "pam_rhost": "192.0.2.7", "pam_user": "root"}},
		{"sudo", "   alice : TTY=pts/0 ; PWD=/home/alice ; USER=#-1 ; COMMAND=/bin/sh -c a ; USER=x", map[string]string{"user": "alice", "TTY": "pts/0", "PWD": "/home/alice", "USER": "#-1", "COMMAND": "/bin/sh -c a ; USER=x"}},
		{"sudo", "bob : user NOT in sudoers ; TTY=pts/1 ; PWD=/ ; USER=root ; COMMAND=/bin/ls", map[string]string{"user": "bob", "TTY": "pts/1", "PWD": "/", "USER": "root", "COMMAND": "/bin/ls"}},
	} {
		want := map[string]string{"message": c.msg, "program": c.program}
		maps.Copy(want, c.want)
		if got := (syslogEntry{Program: c.program, Message: c.msg}).fields(); !maps.Equal(got, want) {
			t.Errorf("%s: %s\n got %v\nwant %v", c.program, c.msg, got, want)
		}
	}
}

func FuzzSyslog(f *testing.F) {
	f.Add("Dec 29 08:00:00 h sudo: a : USER=b ; COMMAND=c")
	f.Add("Dec 29 08:00:00 h sshd[1]: Failed password for a from b port 1 ssh2")
	f.Add(`{"__REALTIME_TIMESTAMP":"1","MESSAGE":[1,2],"SYSLOG_IDENTIFIER":["a"]}`)
	f.Fuzz(func(t *testing.T, s string) {
		check := func(e syslogEntry) {
			for k, v := range e.fields() {
				if utf8.ValidString(s) && !utf8.ValidString(v) {
					t.Errorf("%s is not text: %q", k, v)
				}
			}
			_ = logSummary("syslog", e.fields())
		}
		if e, ok := parseSyslogLine(s, time.Time{}); ok {
			check(e)
		}
		if e, _, ok := parseJournalEntry([]byte(s)); ok {
			check(e)
		}
	})
}

func TestSyslogSummary(t *testing.T) {
	e := syslogEntry{Program: "sshd", Message: "Failed\npassword"}
	for service, want := range map[string]string{"sshd": "sshd: Failed password", "auth": "auth: sshd: Failed password"} {
		if got := logSummary(service, e.fields()); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}
