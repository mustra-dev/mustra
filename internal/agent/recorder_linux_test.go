//go:build linux

package agent

import (
	"testing"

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
