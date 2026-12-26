package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A user limited to "Site A" who could manage groups added prod-dc01 to
// Site A, widening their own management rights, and deployed to it.
func TestLimitedUserCannotWidenRightsThroughGroups(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	s := &Server{logger: slog.Default(), store: st, live: &liveConfig{staleAfter: time.Hour}, syslog: &syslogSink{}}
	s.auth = auth.New(ctx, st, nil, false, slog.Default())

	tag := "grpauthz" + idgen.New("")[:8]
	agent := func(host string) string {
		id := "agt-" + strings.ReplaceAll(idgen.New(""), "-", "")[:32]
		if err := st.RecordFacts(ctx, proto.Facts{AgentID: id, Timestamp: time.Now().UTC(), Hostname: host + "-" + tag, OS: "linux"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), id) })
		return id
	}
	lab, lab2, prod := agent("lab-pc01"), agent("lab-pc02"), agent("prod-dc01")
	group := func(name string, members ...string) *store.ComputerGroup {
		g, err := st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: idgen.New("cgrp-"), Name: name + " " + tag,
			Kind: "static", MatchMode: "all", MemberIDs: members})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _, _ = st.DeleteComputerGroupAndOrphans(context.Background(), g.ID) })
		return g
	}
	siteA := group("Site A", lab, lab2)
	scratch := group("Scratch", lab)
	servers := group("Servers", prod)
	approvalOnly := group("Needs approval", lab)
	pol := store.ApprovalPolicy{ID: idgen.New("ap-"), Name: "lab approvals " + tag, Module: "deploy", GroupIDs: []string{approvalOnly.ID}, Enabled: true}
	if err := st.UpsertApprovalPolicy(ctx, pol); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteApprovalPolicy(context.Background(), pol.ID) })

	role, err := st.CreateRole(ctx, idgen.New("role-"), "Site A operators "+tag, "",
		[]string{auth.PermFleetRead, auth.PermDeployManage, auth.PermGroupsManage}, []string{siteA.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteRole(context.Background(), role.ID) })
	op, err := st.CreateLocalUser(ctx, idgen.New("usr-"), "operator-"+tag, "", "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), op.ID) })
	if err := st.AssignUserRole(ctx, op.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	admin := &store.User{ID: "usr-admin-" + tag, Username: "admin-" + tag, IsAdmin: true, Active: true}

	call := func(u *store.User, method, path, id, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		if id != "" {
			req.SetPathValue("id", id)
		}
		req = req.WithContext(auth.WithUser(req.Context(), u))
		rec := httptest.NewRecorder()
		if method == http.MethodDelete {
			s.handleDeleteComputerGroup(rec, req)
		} else {
			s.handleUpsertComputerGroup(rec, req)
		}
		return rec
	}
	static := func(name string, members ...string) string {
		return `{"name":"` + name + ` ` + tag + `","kind":"static","match_mode":"all","member_ids":["` + strings.Join(members, `","`) + `"]}`
	}
	refused := func(what string, rec *httptest.ResponseRecorder, want string) {
		t.Helper()
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("%s: %d %q, want 403 mentioning %q", what, rec.Code, rec.Body.String(), want)
		}
	}
	allowed := func(what string, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Errorf("%s: %d %q, want 200", what, rec.Code, rec.Body.String())
		}
	}

	// The report: add prod-dc01 to the group that is the operator's own
	// management rights.
	refused("add prod-dc01 to Site A", call(op, "PUT", "/api/groups/"+siteA.ID, siteA.ID, static("Site A", lab, prod)), "decides access")
	// Even narrowing it: the group is somebody's rights.
	refused("narrow Site A", call(op, "PUT", "/api/groups/"+siteA.ID, siteA.ID, static("Site A", lab)), "decides access")
	refused("delete Site A", call(op, "DELETE", "/api/groups/"+siteA.ID, siteA.ID, ""), "decides access")
	// Taking an endpoint out of an approval policy's group skips approval.
	refused("empty an approval group", call(op, "PUT", "/api/groups/"+approvalOnly.ID, approvalOnly.ID, static("Needs approval")), "approval policy")
	// A group the operator does not fully manage.
	refused("edit Servers", call(op, "PUT", "/api/groups/"+servers.ID, servers.ID, static("Servers")), "outside your management rights")
	refused("delete Servers", call(op, "DELETE", "/api/groups/"+servers.ID, servers.ID, ""), "outside your management rights")
	// A new group, or one of their own, with an endpoint they do not manage.
	refused("new group with prod-dc01", call(op, "POST", "/api/groups", "", static("Mine", lab, prod)), "outside your management rights")
	refused("add prod-dc01 to Scratch", call(op, "PUT", "/api/groups/"+scratch.ID, scratch.ID, static("Scratch", lab, prod)), "outside your management rights")
	// A dynamic group is checked against what it matches now.
	refused("dynamic group matching prod-dc01", call(op, "POST", "/api/groups", "",
		`{"name":"dyn `+tag+`","kind":"dynamic","match_mode":"all","rules":[{"field":"hostname","op":"equals","value":"prod-dc01-`+tag+`"}]}`), "outside your management rights")

	// Within their rights, groups still work for them.
	allowed("edit Scratch within rights", call(op, "PUT", "/api/groups/"+scratch.ID, scratch.ID, static("Scratch", lab, lab2)))
	rec := call(op, "POST", "/api/groups", "", static("Mine", lab))
	allowed("new group within rights", rec)
	var made store.ComputerGroup
	if json.Unmarshal(rec.Body.Bytes(), &made) == nil && made.ID != "" {
		t.Cleanup(func() { _, _, _ = st.DeleteComputerGroupAndOrphans(context.Background(), made.ID) })
	}
	// And an administrator is unaffected.
	allowed("admin adds prod-dc01 to Site A", call(admin, "PUT", "/api/groups/"+siteA.ID, siteA.ID, static("Site A", lab, lab2, prod)))
}
