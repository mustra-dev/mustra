package store

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
)

func TestPruneRequestsKeepsWhatTellsWhoAgreed(t *testing.T) {
	s := openRetentionTestStore(t)
	ctx := context.Background()
	old, before, now := time.Now().Add(-60*24*time.Hour), time.Now().Add(-30*24*time.Hour), time.Now()
	check := func(table string, want map[string]bool) {
		t.Helper()
		for id, kept := range want {
			if s.testExists(t, table, "id", id) != kept {
				t.Errorf("%s %s: kept %v, want %v", table, id, !kept, kept)
			}
		}
	}

	id := func(name string) string { return idgen.New(name + "-") }
	denied, expired, pending, cutOff, recent, fix, rollout := id("denied"), id("expired"), id("pending"), id("cut"), id("recent"), id("fix"), id("rollout")
	approval := `INSERT INTO approval_requests (id, module, summary, method, path, body, requested_by, requested_at, expires_at, decided_at, state, run_state)
		VALUES ($1,'deploy','x','POST','/x','{}','asker',$2,$2,$3,$4,$5)`
	s.testExec(t, approval, denied, old, old, "denied", "")
	s.testExec(t, approval, expired, old, nil, "expired", "")
	s.testExec(t, approval, pending, old, nil, "pending", "")
	s.testExec(t, approval, cutOff, old, old, "approved", "started")
	s.testExec(t, approval, recent, old, now, "approved", "")
	s.testExec(t, approval, fix, old, old, "approved", "")
	s.testExec(t, approval, rollout, old, old, "approved", "")
	item := id("tri")
	s.testExec(t, `INSERT INTO triage_items (id, source, title) VALUES ($1, 'manual', 'x')`, item)
	t.Cleanup(func() { s.testExec(t, `DELETE FROM triage_items WHERE id = $1`, item) })
	s.testExec(t, `INSERT INTO triage_fixes (id, item_id, kind, ref_id, agent_id, approval_id) VALUES ($1,$2,'patches','x','agt-x',$3)`, id("tfx"), item, fix)
	s.testExec(t, `INSERT INTO triage_rollouts (id, item_id, fix_id, target_kind, target_id, approval_id) VALUES ($1,$2,'x','group','x',$3)`, id("trr"), item, rollout)
	if _, err := s.PruneApprovalRequests(ctx, before); err != nil {
		t.Fatal(err)
	}
	check("approval_requests", map[string]bool{denied: false, expired: false, pending: true, cutOff: true, recent: true, fix: true, rollout: true})

	agent := id("agt")
	s.testExec(t, `INSERT INTO agents (agent_id, hostname, os, arch, site) VALUES ($1,'h','linux','amd64','')`, agent)
	t.Cleanup(func() { s.testExec(t, `DELETE FROM agents WHERE agent_id = $1`, agent) })
	unused, refused, shell, remote, open, asked, fresh := id("unused"), id("refused"), id("shell"), id("remote"), id("open"), id("asked"), id("fresh")
	grant := `INSERT INTO jump_grants (id, agent_id, requested_by, decided_by, state, requested_at, decided_at, expires_at) VALUES ($1,$2,'asker','agreed',$3,$4,$5,$6)`
	s.testExec(t, grant, unused, agent, "expired", old, old, old)
	s.testExec(t, grant, refused, agent, "denied", old, old, nil)
	s.testExec(t, grant, shell, agent, "expired", old, old, old)
	s.testExec(t, grant, remote, agent, "revoked", old, old, old)
	s.testExec(t, grant, open, agent, "approved", old, now, now.Add(time.Hour))
	s.testExec(t, grant, asked, agent, "pending", old, nil, nil)
	s.testExec(t, grant, fresh, agent, "pending", now.Add(-24*time.Hour), nil, nil)
	session := id("shs")
	s.testExec(t, `INSERT INTO shell_sessions (id, agent_id, opened_by, approved_by, opened_at, closed_at, grant_id) VALUES ($1,$2,'asker','agreed',$3,$3,$4)`, session, agent, old, shell)
	s.testExec(t, `INSERT INTO remote_sessions (id, agent_id, username, protocol, grant_id, expires_at, ended_at) VALUES ($1,$2,'asker','rdp',$3,$4,$4)`, id("rem"), agent, remote, old)
	if _, err := s.PruneJumpGrants(ctx, before); err != nil {
		t.Fatal(err)
	}
	check("jump_grants", map[string]bool{unused: false, refused: false, shell: true, remote: true, open: true, asked: true, fresh: true})
	if tr, err := s.GetSessionTranscript(ctx, session); err != nil || tr == nil || tr.ApprovedBy != "agreed" {
		t.Errorf("the transcript no longer says who agreed: %+v %v", tr, err)
	}

	// Asked two months ago and never answered: nobody may open it now.
	if _, err := s.ExpireJumpGrants(ctx); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{asked: "expired", fresh: "pending", open: "approved"} {
		if g, err := s.GetJumpGrant(ctx, id); err != nil || g == nil || g.State != want {
			t.Errorf("grant %s: %+v %v, want %s", id, g, err, want)
		}
	}
}
