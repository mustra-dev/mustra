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

// An operator limited to one computer group was refused Run now on a
// fleet-wide playbook, but could give it a webhook trigger or a schedule,
// and it then ran on every endpoint. Unattended runs now act as their
// authors, and saving a schedule or trigger is checked like any other
// definition.
func TestUnattendedPlaybookActsAsItsAuthors(t *testing.T) {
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

	// Two online endpoints with an OS of their own, so the fleet-wide
	// playbook below reaches exactly these two in a shared database.
	osName := "pbauthz" + idgen.New("")[:8]
	agent := func(host string) string {
		id := "agt-" + strings.ReplaceAll(idgen.New(""), "-", "")[:32]
		if err := st.RecordFacts(ctx, proto.Facts{AgentID: id, Timestamp: time.Now().UTC(), Hostname: host, OS: osName}); err != nil {
			t.Fatal(err)
		}
		if err := st.RecordHeartbeat(ctx, id, time.Now().UTC()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), id) })
		return id
	}
	lab, prod := agent("lab-pc01"), agent("prod-dc01")

	g, err := st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: idgen.New("cgrp-"), Name: "Lab " + osName,
		Kind: "static", MatchMode: "all", MemberIDs: []string{lab}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _, _ = st.DeleteComputerGroupAndOrphans(context.Background(), g.ID) })
	role, err := st.CreateRole(ctx, idgen.New("role-"), "Lab operators "+osName, "",
		[]string{auth.PermFleetRead, auth.PermDeployManage}, []string{g.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteRole(context.Background(), role.ID) })
	op, err := st.CreateLocalUser(ctx, idgen.New("usr-"), "operator-"+osName, "", "operator")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), op.ID) })
	if err := st.AssignUserRole(ctx, op.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	admin, err := st.CreateLocalUser(ctx, idgen.New("usr-"), "admin-"+osName, "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), admin.ID) })
	if _, err := st.SetUserAdmin(ctx, admin.ID, true); err != nil {
		t.Fatal(err)
	}

	// Fleet-wide (no group) on this OS: lab-pc01 and prod-dc01.
	pb := store.Playbook{ID: idgen.New("pb-"), Name: "x " + osName, OS: osName, Enabled: true,
		Steps: []byte(`[{"id":"pbs-1","kind":"wait","seconds":1}]`), UpdatedBy: op.Username}
	if err := st.UpsertPlaybook(ctx, pb, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeletePlaybook(context.Background(), pb.ID) })
	saved, err := st.GetPlaybook(ctx, pb.ID)
	if err != nil || saved == nil {
		t.Fatalf("saved playbook: %v", err)
	}
	pb = *saved

	only, dropped, err := s.unattendedPlaybookReach(ctx, pb, op.Username)
	if err != nil || !only[lab] || only[prod] || dropped != 1 {
		t.Fatalf("operator's schedule: only=%v dropped=%d err=%v; want lab-pc01 alone", only, dropped, err)
	}
	// A trigger an administrator made does not widen the operator's
	// playbook, and the operator's trigger does not widen an
	// administrator's.
	if only, _, err = s.unattendedPlaybookReach(ctx, pb, admin.Username, op.Username); err != nil || only[prod] {
		t.Fatalf("admin trigger on operator's playbook reached prod-dc01: %v %v", only, err)
	}
	if only, dropped, err = s.unattendedPlaybookReach(ctx, pb, admin.Username); err != nil || !only[lab] || !only[prod] || dropped != 0 {
		t.Fatalf("administrator: only=%v dropped=%d err=%v; want both", only, dropped, err)
	}
	if _, _, err = s.unattendedPlaybookReach(ctx, pb, "nobody-"+osName); err == nil {
		t.Fatal("a run acting as a user who does not exist was allowed")
	}
	if _, err := st.SetUserActive(ctx, op.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.unattendedPlaybookReach(ctx, pb, op.Username); err == nil {
		t.Fatal("a run acting as an inactive user was allowed")
	}
	if _, err := st.SetUserActive(ctx, op.ID, true); err != nil {
		t.Fatal(err)
	}

	// Saving: the trigger and the schedule from the report are refused
	// before the handlers run; the same save on the operator's own group
	// gets through the gate.
	opUser, err := st.GetUserByUsername(ctx, op.Username)
	if err != nil || opUser == nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ pattern, method, path, body string }{
		{"POST /api/playbook-triggers", "POST", "/api/playbook-triggers", `{"playbook_id":"` + pb.ID + `","kind":"webhook","enabled":true}`},
		{"POST /api/playbooks", "POST", "/api/playbooks", `{"name":"y","os":"` + osName + `","schedule_kind":"daily","time_of_day":"03:00","steps":[]}`},
	} {
		rec := serveGated(s, c.pattern, c.method, c.path, c.body, opUser, nil)
		if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "management rights") {
			t.Errorf("%s by the limited operator: %d %q, want 403", c.pattern, rec.Code, rec.Body.String())
		}
	}
	rec := serveGated(s, "POST /api/playbooks", "POST", "/api/playbooks",
		`{"name":"y","os":"`+osName+`","group_id":"`+g.ID+`","schedule_kind":"daily","time_of_day":"03:00","steps":[]}`, opUser, nil)
	if rec.Code == http.StatusForbidden {
		t.Errorf("a schedule on the operator's own group was refused: %q", rec.Body.String())
	}
}
