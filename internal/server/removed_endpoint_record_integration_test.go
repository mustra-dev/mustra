package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Removing an endpoint took the transcripts of what was done on it along, and
// left its remote desktop recordings with nothing that leads to them.
func TestTheRecordOfSessionsOutlivesTheEndpoint(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	s.agentHubKick = make(chan struct{}, 1)
	ctx := context.Background()
	t.Setenv("MUSTRA_REMOTE_RECORDINGS_DIR", t.TempDir())
	conn, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close(ctx) })
	agents, err := f.st.ListAgents(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	hosts := map[string]string{}
	for _, a := range agents {
		hosts[a.AgentID] = a.Hostname
	}
	// What the previous release had.
	old := func(table string) {
		t.Helper()
		if _, err := conn.Exec(ctx, `ALTER TABLE `+table+` DROP CONSTRAINT IF EXISTS `+table+`_agent_id_fkey, ADD CONSTRAINT `+table+`_agent_id_fkey FOREIGN KEY (agent_id) REFERENCES agents(agent_id) ON DELETE CASCADE NOT VALID`); err != nil {
			t.Fatal(err)
		}
	}
	old("shell_sessions")
	old("remote_sessions")

	type record struct{ agent, shell, remote string }
	open := func(agent string) record {
		t.Helper()
		r := record{agent, idgen.New("sh-"), idgen.New("rs")}
		grant, err := f.st.CreateJumpGrant(ctx, store.JumpGrant{ID: idgen.New("jg-"), AgentID: agent, Hostname: hosts[agent], RequestedBy: "ann", State: "approved", MaxMinutes: 30, RequestedAt: time.Now()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Exec(ctx, `UPDATE jump_grants SET decided_by = 'ben', expires_at = now() + interval '1 hour' WHERE id = $1`, grant.ID); err != nil {
			t.Fatal(err)
		}
		if err := f.st.CreateShellSession(ctx, store.ShellSession{ID: r.shell, AgentID: agent, OpenedBy: "ann", WorkingDir: "/", Reason: "INC-1", GrantID: grant.ID}); err != nil {
			t.Fatal(err)
		}
		id, err := f.st.RecordShellCommand(ctx, r.shell, agent, "ann", "rm -rf /srv/evidence")
		if err != nil {
			t.Fatal(err)
		}
		if err := f.st.FinishShellCommand(ctx, id, "gone", 0); err != nil {
			t.Fatal(err)
		}
		if err := f.st.CreateRemoteSession(ctx, store.RemoteSession{ID: r.remote, AgentID: agent, Hostname: hosts[agent], Username: "ann", Protocol: "rdp", Recording: r.remote, GrantID: grant.ID,
			JITUsername: "mustra-jit", JITState: "active"}); err != nil {
			t.Fatal(err)
		}
		return r
	}
	removed, purged := open(f.ids[0]), open(f.ids[1])
	// Rows of the previous release have neither name nor approver.
	if _, err := conn.Exec(ctx, `UPDATE shell_sessions SET hostname = '', approved_by = ''`); err != nil {
		t.Fatal(err)
	}
	for range 2 { // and the one after that starts again
		again, err := store.Open(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
		if err != nil {
			t.Fatal(err)
		}
		again.Close()
	}

	if rec := serveGated(s, "DELETE /api/agents/{id}", "DELETE", "/api/agents/"+removed.agent, "", f.author, map[string]string{"id": removed.agent}); rec.Code != http.StatusNoContent {
		t.Fatalf("remove: %d %s", rec.Code, rec.Body)
	}
	if _, err := conn.Exec(ctx, `UPDATE agents SET managed = false, retired_at = now() - interval '30000 days' WHERE agent_id = $1`, purged.agent); err != nil {
		t.Fatal(err)
	}
	if n, err := f.st.PurgeRetiredAgents(ctx, 29999*24*time.Hour); err != nil || n != 1 {
		t.Fatalf("purged %d, %v", n, err)
	}

	for how, r := range map[string]record{"removed": removed, "purged": purged} {
		host := hosts[r.agent]
		if rec := serveGated(s, "GET /api/sessions", "GET", "/api/sessions", "", f.author, nil); !strings.Contains(rec.Body.String(), r.shell) {
			t.Errorf("%s: the list of transcripts has lost it", how)
		}
		rec := serveGated(s, "GET /api/sessions/{id}", "GET", "/api/sessions/"+r.shell, "", f.author, map[string]string{"id": r.shell})
		var got store.SessionTranscript
		_ = json.Unmarshal(rec.Body.Bytes(), &got)
		if rec.Code != 200 || got.Hostname != host || got.ApprovedBy != "ben" || got.Reason != "INC-1" || got.ClosedAt == nil ||
			len(got.Commands) != 1 || got.Commands[0].Output != "gone" || got.Commands[0].Hostname != host {
			t.Errorf("%s: transcript: %d %s", how, rec.Code, rec.Body)
		}
		if err := os.WriteFile(filepath.Join(remoteRecordingsDir(), r.remote), []byte("screen"), 0o600); err != nil {
			t.Fatal(err)
		}
		if rec := serveGated(s, "GET /api/remote/sessions/{id}/recording", "GET", "/api/remote/sessions/"+r.remote+"/recording", "", f.author, map[string]string{"id": r.remote}); rec.Code != 200 || rec.Body.String() != "screen" {
			t.Errorf("%s: recording: %d %s", how, rec.Code, rec.Body)
		}
		// An endpoint that no longer exists gets no new session.
		if err := f.st.CreateShellSession(ctx, store.ShellSession{ID: idgen.New("sh-"), AgentID: r.agent, OpenedBy: "ann"}); !errors.Is(err, store.ErrUnknownAgent) {
			t.Errorf("%s: a new Direct Connect session: %v", how, err)
		}
		if err := f.st.CreateRemoteSession(ctx, store.RemoteSession{ID: idgen.New("rs"), AgentID: r.agent}); !errors.Is(err, store.ErrUnknownAgent) {
			t.Errorf("%s: a new remote session: %v", how, err)
		}
		// Its open remote session is ended, and its temporary account is not
		// asked after for ever.
		ends, err := f.st.RemoteSessionsToEnd(ctx, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, e := range ends {
			found = found || e.ID == r.remote
		}
		if !found {
			t.Errorf("%s: its remote session stays open", how)
		}
		waiting := func() bool {
			due, err := f.st.RemoteJITToRemove(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, d := range due {
				if d.ID == r.remote {
					return true
				}
			}
			return false
		}
		if err := f.st.EndRemoteSession(ctx, r.remote, "test"); err != nil {
			t.Fatal(err)
		}
		if !waiting() {
			t.Errorf("%s: its temporary account is not removed", how)
		}
		if _, err := conn.Exec(ctx, `UPDATE remote_sessions SET jit_attempts = 10 WHERE id = $1`, r.remote); err != nil {
			t.Fatal(err)
		}
		if waiting() {
			t.Errorf("%s: still asked after ten attempts", how)
		}
	}
}

// Hanging up right after a request took its audit row along: the action had
// been done by then, and only its record used the request's context.
func TestAuditIsWrittenWhenTheCallerHasHungUp(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	target := idgen.New("gone-")
	r := httptest.NewRequest("POST", "/", nil)
	ctx, cancel := context.WithCancel(auth.WithUser(r.Context(), f.author))
	cancel()
	s.audit(ctx, auditEvent{Action: "test.hung_up", Actor: f.author.Username, Target: target})
	events, err := f.st.ListAuditEvents(t.Context(), "test.hung_up", f.author.Username, "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Target != target {
		t.Errorf("recorded: %+v", events)
	}
	// What has to be recorded before it is done is still refused.
	if err := s.auditStrict(ctx, auditEvent{Action: "test.hung_up_strict", Actor: f.author.Username}); err == nil {
		t.Error("an action nobody waits for any more was let through")
	}
}
