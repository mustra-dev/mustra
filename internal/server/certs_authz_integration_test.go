package server

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Revoking or dropping a certificate, or an app credential pushed to an
// endpoint, needs management rights over that endpoint, as renewing does.
func TestCertificateChangesNeedRightsOverTheEndpoint(t *testing.T) {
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
	s.routes()

	tag := idgen.New("")[:8]
	agent := func() string {
		id := idgen.New("agt-")
		if err := st.RecordFacts(ctx, proto.Facts{AgentID: id, Timestamp: time.Now().UTC(), Hostname: id, OS: "linux"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), id) })
		return id
	}
	mine, other := agent(), agent()
	g, err := st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: idgen.New("cgrp-"), Name: "mine " + tag, Kind: "static", MatchMode: "all", MemberIDs: []string{mine}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _, _ = st.DeleteComputerGroupAndOrphans(context.Background(), g.ID) })
	role, err := st.CreateRole(ctx, idgen.New("role-"), "limited "+tag, "", []string{auth.PermFleetRead, auth.PermDeployManage}, []string{g.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteRole(context.Background(), role.ID) })
	op, err := st.CreateLocalUser(ctx, idgen.New("usr-"), "limited-"+tag, "", "limited")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), op.ID) })
	if err := st.AssignUserRole(ctx, op.ID, role.ID); err != nil {
		t.Fatal(err)
	}

	managed := func(agentID string) string {
		id := idgen.New("mc-")
		if err := st.SaveManagedCert(ctx, store.ManagedCert{ID: id, AgentID: agentID, Name: id, Names: []string{id}, CertPath: "/etc/" + id, CA: "private"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteManagedCert(context.Background(), id) })
		return id
	}
	issued := func(agentID, managedID string) string {
		id := idgen.New("ci-")
		until := time.Now().Add(24 * time.Hour)
		if err := st.RecordCertIssuance(ctx, store.CertIssuance{ID: id, ManagedCertID: managedID, AgentID: agentID, Name: id, Names: []string{id}, CA: "private",
			Serial: id, Fingerprint: id, NotAfter: &until, Source: "issued", IssuedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	pushed := func(agentID string) string {
		id := idgen.New("ac-")
		if err := st.SaveAppCredential(ctx, store.AppCredential{ID: id, AppName: id, Mode: "push", PushAgentID: agentID}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteAppCredential(context.Background(), id) })
		return id
	}

	const revoke, unmanage, drop = "POST /api/certificates/issued/{id}/revoke", "DELETE /api/certificates/managed/{id}", "DELETE /api/certificates/apps/credentials/{id}"
	const edit, editCred = "PUT /api/certificates/managed/{id}", "PUT /api/certificates/apps/credentials/{id}"
	const body = `{"reason":"superseded"}`
	otherCert, mineCert := managed(other), managed(mine)
	for _, c := range []struct {
		what, pattern, id string
		body              string
		want              int
	}{
		{"revoke elsewhere", revoke, issued(other, otherCert), body, http.StatusForbidden},
		{"revoke one whose replacement goes elsewhere", revoke, issued(mine, otherCert), body, http.StatusForbidden},
		{"take over a certificate elsewhere", edit, otherCert, `{"agent_id":"` + mine + `"}`, http.StatusForbidden},
		{"move my own elsewhere", edit, mineCert, `{"agent_id":"` + other + `"}`, http.StatusForbidden},
		{"take over a credential pushed elsewhere", editCred, pushed(other), `{"mode":"push","push_agent_id":"` + mine + `"}`, http.StatusForbidden},
		{"edit my own", edit, mineCert, `{"agent_id":"` + mine + `"}`, http.StatusBadRequest}, // past the gate, to the handler
		{"stop managing elsewhere", unmanage, otherCert, body, http.StatusForbidden},
		{"delete a credential pushed elsewhere", drop, pushed(other), body, http.StatusForbidden},
		{"revoke an unknown one", revoke, "ci-none", body, http.StatusNotFound},
		{"revoke my own", revoke, issued(mine, mineCert), body, http.StatusOK},
		{"stop managing my own", unmanage, mineCert, body, http.StatusNoContent},
		{"delete a credential pushed to my own", drop, pushed(mine), body, http.StatusNoContent},
	} {
		method, _, _ := strings.Cut(c.pattern, " ")
		rec := serveGated(s, c.pattern, method, "/", c.body, op, map[string]string{"id": c.id})
		if rec.Code != c.want {
			t.Errorf("%s: %d %q, want %d", c.what, rec.Code, rec.Body.String(), c.want)
		}
	}
	if mc, _ := st.GetManagedCert(ctx, otherCert); mc == nil {
		t.Error("the other endpoint's certificate is no longer managed")
	}

	// The action group binds an administrator too, on both sides of an edit.
	if _, err := st.UpsertActionGroup(ctx, store.ActionGroup{Module: "deploy", GroupIDs: []string{g.ID}, Enabled: true, UpdatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteActionGroup(context.Background(), "deploy") })
	s.invalidateAccess()
	admin := &store.User{ID: "usr-root", Username: "root", IsAdmin: true, Active: true}
	for _, c := range [][2]string{{pushed(mine), other}, {pushed(other), mine}} {
		rec := serveGated(s, editCred, "PUT", "/", `{"mode":"push","push_agent_id":"`+c[1]+`","push_path":"/etc/app/secret"}`, admin, map[string]string{"id": c[0]})
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "action group") {
			t.Errorf("an edit outside the action group: %d %q, want 403 naming it", rec.Code, rec.Body)
		}
	}
}
