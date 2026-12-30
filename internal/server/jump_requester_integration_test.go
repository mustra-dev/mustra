package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Approved access takes a second person, is used by who asked for it, and
// always ends when the approval says.
func TestJumpGrantIsBoundToThePersonBehindIt(t *testing.T) {
	s, st, agents := rolloutFixture(t)
	s.auth = &auth.Auth{}
	ctx := context.Background()
	g, err := st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: idgen.New("cgrp-"), Name: "jump " + idgen.New(""), Kind: "static",
		MatchMode: "all", MemberIDs: agents[:1], CreatedBy: "t"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _, _ = st.DeleteComputerGroupAndOrphans(context.Background(), g.ID) })
	policy := store.JumpPolicy{ID: idgen.New("jp-"), Name: "p", GroupIDs: []string{g.ID}, RequireApproval: true, MaxMinutes: 30, Priority: 1000, Enabled: true}
	if err := st.UpsertJumpPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteJumpPolicy(context.Background(), policy.ID) })

	person := func(name string) context.Context {
		return auth.WithUser(ctx, &store.User{ID: "usr-" + name, Username: name, IsAdmin: true, Active: true})
	}
	token := func(id, name, creator string) context.Context {
		return auth.WithToken(auth.WithUser(ctx, &store.User{ID: auth.APITokenUserID, Username: "token:" + name}),
			[]string{auth.PermDeployManage, auth.PermJumpApprove}, &auth.TokenInfo{ID: id, Name: name, CreatorID: "usr-" + creator, CreatorAdmin: true})
	}
	call := func(c context.Context, h http.HandlerFunc, id string, body any) (int, map[string]any) {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequestWithContext(c, "POST", "/", strings.NewReader(string(raw)))
		r.SetPathValue("id", id)
		rec := httptest.NewRecorder()
		h(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	ask := func(c context.Context) string {
		t.Helper()
		code, out := call(c, s.handleRequestJumpAccess, "", map[string]string{"agent_id": agents[0]})
		grant, _ := out["grant"].(map[string]any)
		if code != 200 || grant == nil {
			t.Fatalf("asking for access: %d %v", code, out)
		}
		return grant["id"].(string)
	}
	approve := func(c context.Context, id string) int {
		code, _ := call(c, s.handleDecideJumpGrant, id, map[string]string{"decision": "approve"})
		return code
	}
	open := func(c context.Context, reason string) (int, string) {
		code, out := call(c, s.handleOpenShell, "", map[string]string{"agent_id": agents[0], "reason": reason})
		id, _ := out["session_id"].(string)
		return code, id
	}

	aliceToken := token("tok-a", "ci", "alice")
	mine := ask(person("alice"))
	if code := approve(aliceToken, mine); code != http.StatusForbidden {
		t.Errorf("approved an own request through a token: %d", code)
	}
	tokens := ask(aliceToken)
	if code := approve(person("alice"), tokens); code != http.StatusForbidden {
		t.Errorf("approved an own token's request: %d", code)
	}
	if code := approve(token("tok-a2", "other", "alice"), tokens); code != http.StatusForbidden {
		t.Errorf("approved a token's request through another own token: %d", code)
	}
	if code := approve(person("bob"), tokens); code != 200 {
		t.Fatalf("a second person's approval: %d", code)
	}
	// Another person's token of the same name does not get to use it.
	if code, _ := open(token("tok-b", "ci", "mallory"), ""); code != http.StatusForbidden {
		t.Errorf("a token of the same name used the grant: %d", code)
	}
	// A reason the database cannot store as given does not lose the deadline.
	code, id := open(aliceToken, "ticket\x00 7")
	if code != 200 {
		t.Fatalf("opening with the grant: %d", code)
	}
	sess, err := st.GetShellSession(ctx, id)
	if err != nil || sess == nil {
		t.Fatal(sess, err)
	}
	if sess.GrantID != tokens || sess.ExpiresAt == nil || time.Until(*sess.ExpiresAt) > 31*time.Minute || sess.Reason != "ticket 7" {
		t.Errorf("session %+v", sess)
	}

	// Grants from before the person was recorded still work by name.
	old := store.JumpGrant{ID: idgen.New("jg-"), AgentID: agents[0], RequestedBy: "carol", MaxMinutes: 30, State: "pending"}
	if _, err := st.CreateJumpGrant(ctx, old); err != nil {
		t.Fatal(err)
	}
	if code := approve(person("carol"), old.ID); code != http.StatusForbidden {
		t.Errorf("an own request from before the upgrade: %d", code)
	}
	if code := approve(person("bob"), old.ID); code != 200 {
		t.Errorf("approving a request from before the upgrade: %d", code)
	}
	if code, _ := open(person("carol"), ""); code != 200 {
		t.Errorf("using a grant from before the upgrade: %d", code)
	}
}
