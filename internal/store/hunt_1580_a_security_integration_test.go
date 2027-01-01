package store

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// A desktop opened by somebody whose account is then deactivated or deleted
// went on until they closed it.
func TestADesktopEndsWithItsUsersAccount(t *testing.T) {
	s := openRetentionTestStore(t)
	ctx := context.Background()
	agent := idgen.New("agt-")
	s.testExec(t, `INSERT INTO agents (agent_id, hostname, os, arch, site) VALUES ($1,'h','windows','amd64','')`, agent)
	t.Cleanup(func() {
		s.testExec(t, `DELETE FROM remote_sessions WHERE agent_id = $1`, agent)
		s.testExec(t, `DELETE FROM agents WHERE agent_id = $1`, agent)
	})
	for name, c := range map[string]struct {
		after func(id string) error
		ends  bool
	}{
		"in use": {func(string) error { return nil }, false},
		"renamed": {func(id string) error {
			s.testExec(t, `UPDATE users SET username = username || '-2' WHERE id = $1`, id)
			return nil
		}, false},
		"deactivated": {func(id string) error { _, err := s.SetUserActive(ctx, id, false); return err }, true},
		"deleted":     {func(id string) error { return s.DeleteUser(ctx, id) }, true},
	} {
		u, err := s.CreateLocalUser(ctx, idgen.New("usr-"), idgen.New("desk-"), "", "x")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.DeleteUser(context.Background(), u.ID) })
		id := idgen.New("rs")
		if err := s.CreateRemoteSession(ctx, RemoteSession{ID: id, AgentID: agent, Hostname: "h", Username: u.Username, UserID: u.ID, Protocol: "rdp", Provider: "guacamole"}); err != nil {
			t.Fatal(err)
		}
		if err := c.after(u.ID); err != nil {
			t.Fatal(err)
		}
		due, err := s.RemoteSessionsToEnd(ctx, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if got := containsSession(due, id); got != c.ends {
			t.Errorf("%s: ended %v, want %v", name, got, c.ends)
		}
	}
	// Recorded before the account was: as it was.
	id := idgen.New("rs")
	if err := s.CreateRemoteSession(ctx, RemoteSession{ID: id, AgentID: agent, Hostname: "h", Username: "token:x", Protocol: "rdp", Provider: "guacamole"}); err != nil {
		t.Fatal(err)
	}
	if due, err := s.RemoteSessionsToEnd(ctx, time.Hour); err != nil || containsSession(due, id) {
		t.Errorf("a session without an account on record was ended (%v)", err)
	}
}
