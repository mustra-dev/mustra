//go:build linux

package agent

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestLogonFromJournal(t *testing.T) {
	for _, c := range []struct {
		comm, msg string
		want      proto.RecorderEvent
	}{
		{"sshd", "Accepted password for alice from 192.0.2.7 port 4022 ssh2",
			proto.RecorderEvent{Op: "success", User: "alice", Source: "192.0.2.7", LogonType: "ssh-password", Summary: "ssh alice from 192.0.2.7 (password)"}},
		// OpenSSH 9.8 and later.
		{"sshd-session", "Accepted publickey for alice from 2001:db8::1 port 9 ssh2: ED25519 SHA256:x",
			proto.RecorderEvent{Op: "success", User: "alice", Source: "2001:db8::1", LogonType: "ssh-publickey", Summary: "ssh alice from 2001:db8::1 (publickey)"}},
		{"sshd-auth", "Failed password for invalid user a b from 192.0.2.7 port 1 ssh2",
			proto.RecorderEvent{Op: "failure", User: "a b", Source: "192.0.2.7", LogonType: "ssh-password", Reason: "failed password", Summary: "ssh failure for a b from 192.0.2.7"}},
		{"sshd", "Invalid user bob from 192.0.2.7",
			proto.RecorderEvent{Op: "failure", User: "bob", Source: "192.0.2.7", LogonType: "ssh", Reason: "invalid user", Summary: "ssh invalid user bob from 192.0.2.7"}},
		{"sudo", "  alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls",
			proto.RecorderEvent{Op: "success", User: "alice", Source: "local", LogonType: "sudo", Summary: "sudo by alice: /bin/ls"}},
		{"sudo", "alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls",
			proto.RecorderEvent{Op: "failure", User: "alice", Source: "local", LogonType: "sudo", Reason: "bad password", Summary: "sudo failure by alice: /bin/ls"}},
		{"sudo", "  mallory : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/sh -c a ; b",
			proto.RecorderEvent{Op: "failure", User: "mallory", Source: "local", LogonType: "sudo", Reason: "user NOT in sudoers", Summary: "sudo failure by mallory: /bin/sh -c a ; b"}},
		{"sudo", "bob : command not allowed ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id",
			proto.RecorderEvent{Op: "failure", User: "bob", Source: "local", LogonType: "sudo", Reason: "command not allowed", Summary: "sudo failure by bob: /usr/bin/id"}},
		{"sudo", "alice : PWD=/ ; USER=root ; COMMAND=/bin/ls",
			proto.RecorderEvent{Op: "success", User: "alice", Source: "local", LogonType: "sudo", Summary: "sudo by alice: /bin/ls"}},
		{"su", "pam_unix(su:session): session opened for user root(uid=0) by alice(uid=1000)",
			proto.RecorderEvent{Op: "success", User: "root", Source: "local", LogonType: "su", Summary: "su session for root by alice(uid=1000)"}},
	} {
		c.want.Kind, c.want.Process = "logon", c.comm
		if c.comm[0] == 's' && len(c.comm) > 4 {
			c.want.Process = "sshd"
		}
		got, ok := logonFromJournal(c.comm, c.msg)
		if !ok || got.Op != c.want.Op || got.User != c.want.User || got.Source != c.want.Source || got.LogonType != c.want.LogonType ||
			got.Reason != c.want.Reason || got.Summary != c.want.Summary || got.Process != c.want.Process || got.Kind != c.want.Kind {
			t.Errorf("%s: %s\n got %+v\nwant %+v", c.comm, c.msg, got, c.want)
		}
	}
	for _, msg := range []string{"Connection closed by 192.0.2.7 port 1", "Server listening on :: port 22.", "Failed to release session"} {
		if ev, ok := logonFromJournal("sshd", msg); ok {
			t.Errorf("%s: %+v", msg, ev)
		}
	}
}

func TestLogonsFromATextLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "messages")
	if err := os.WriteFile(path, []byte("Dec 29 08:00:00 h auth.info sshd[1]: Accepted password for old from 192.0.2.1 port 1 ssh2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &recorder{agent: &Agent{logger: slog.New(slog.DiscardHandler)}, events: make(chan proto.RecorderEvent, 10), sources: map[string]string{}}
	go r.followLogons(t.Context(), []string{path + ".missing", path})
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		r.sourcesMu.Lock()
		source := r.sources["logon"]
		r.sourcesMu.Unlock()
		if source == path {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the log was not opened")
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("Dec 29 08:00:01 h daemon.info app[2]: Accepted password for x from 192.0.2.1 port 1 ssh2\n" +
		"Dec 29 08:00:02 h auth.info sshd-session[3]: Failed password for root from 192.0.2.9 port 7 ssh2\n"); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-r.events:
		if ev.Op != "failure" || ev.User != "root" || ev.Source != "192.0.2.9" {
			t.Errorf("%+v", ev)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no event")
	}
}
