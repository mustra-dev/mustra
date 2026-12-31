package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

const logindShown = `Name=alice
Timestamp=Wed 2026-12-30 08:15:00 UTC
TTY=tty2
Display=
RemoteHost=
Class=user
State=active

Name=gdm
Timestamp=Wed 2026-12-30 08:00:00 UTC
TTY=tty1
Class=greeter
State=online

Name=alice
Timestamp=Wed 2026-12-30 08:15:01 UTC
Class=manager
State=active

Name=bob
Timestamp=
TTY=pts/0
RemoteHost=192.0.2.7
Class=user
State=closing

Name=root
Timestamp=Wed 2026-12-30 09:00:00 UTC
TTY=pts/1
RemoteHost=192.0.2.8
Class=user-early
State=active
`

// fakeLogind puts the endpoint on a distribution without login records.
func fakeLogind(t *testing.T, script string) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("systemd-logind is Linux")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "loginctl"), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "shown"), []byte(logindShown), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	t.Setenv("SHOWN", filepath.Join(dir, "shown"))
	t.Setenv("HOST_VAR", dir) // where gopsutil looks for run/utmp
}

func TestSignedInUsersWithoutLoginRecords(t *testing.T) {
	fakeLogind(t, `case $1 in
list-sessions) printf '  2 1000 alice seat0 tty2\n c1 120 gdm seat0 tty1\n  5 0 root - pts/1\n' ;;
show-session) case "$*" in *"-- 2 c1 5") cat "$SHOWN"; exit 1 ;; esac ;;
esac
`)
	users, err := collectLoggedInUsers(t.Context())
	want := []proto.LoggedInUser{
		{User: "alice", Terminal: "tty2", Started: "2026-12-30T08:15:00Z"},
		{User: "root", Terminal: "pts/1", Host: "192.0.2.8", Started: "2026-12-30T09:00:00Z"},
	}
	if err != nil || !slices.Equal(users, want) {
		t.Errorf("signed in: %v (%v)", users, err)
	}
	for wanted, name := range map[string]string{"": "alice", "alice": "alice", "bob": "", "gdm": ""} {
		if got, err := deployUser(wanted); got != name || (err == nil) != (name != "") {
			t.Errorf("deployment for %q runs as %q (%v)", wanted, got, err)
		}
	}
	if got := interactiveUser(); got != "alice" {
		t.Errorf("the person at the desktop is %q", got)
	}
}

func TestNobodySignedInWithoutLoginRecords(t *testing.T) {
	for name, script := range map[string]string{"nobody": "exit 0\n", "no logind": "exit 1\n"} {
		t.Run(name, func(t *testing.T) {
			fakeLogind(t, script)
			if users, err := collectLoggedInUsers(t.Context()); err != nil || users == nil || len(users) != 0 {
				t.Errorf("%v (%v)", users, err)
			}
			if u, err := deployUser(""); err == nil {
				t.Errorf("runs as %q", u)
			}
		})
	}
}

func FuzzParseLogindSessions(f *testing.F) {
	f.Add(logindShown)
	f.Add("Name=\n\nClass=user\nName=a=b\n")
	f.Fuzz(func(t *testing.T, out string) {
		for _, u := range parseLogindSessions(out) {
			if u.User == "" || strings.ContainsAny(u.User, "\n") {
				t.Errorf("a session of %q", u.User)
			}
		}
		if n := len(loginctlIDs(out)); n > maxLoginSessions {
			t.Errorf("%d sessions", n)
		}
	})
}
