package server

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func hasAudit(t *testing.T, s *Server, action, target string) bool {
	t.Helper()
	events, err := s.store.ListAuditEvents(context.Background(), action, "", "", 200)
	if err != nil {
		t.Fatal(err)
	}
	return slices.ContainsFunc(events, func(e store.AuditEvent) bool { return e.Action == action && e.Target == target })
}

// A rule paused because its author left runs again once somebody with an
// account saves it, as the audit log says; while its author is there, the
// rule stays theirs.
func TestRevealRuleSavedAgainAfterItsAuthorLeft(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	gone, err := f.st.CreateLocalUser(ctx, idgen.New("usr-"), idgen.New("left-"), "", "left")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteUser(context.Background(), gone.ID) })
	save := func(u *store.User, id string) store.RevealRule {
		t.Helper()
		rec := ask(s.handleSaveRevealRule, u, "POST", "/api/reveal/rules", `{"id":"`+id+`","name":"cards","enabled":true,"group_ids":["cgrp-nobody"],
			"roots":{"linux":["/srv"]},"pattern_ids":["credit_card"],"interval_hours":24,"min_matches":1}`)
		var out store.RevealRule
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("save: %d %s", rec.Code, rec.Body)
		}
		return out
	}
	rule := save(gone, "")
	t.Cleanup(func() { _ = f.st.DeleteRevealRule(context.Background(), rule.ID) })
	if got := save(f.author, rule.ID); got.CreatedBy != gone.Username {
		t.Errorf("saved by somebody else while its author is active: runs as %q, want %q", got.CreatedBy, gone.Username)
	}
	// An account that could not be read is not one that is gone.
	withoutTable(t, "users", func() {
		if _, _, err := s.dispatchRevealRule(ctx, rule, nil, false, false); err == nil || errors.Is(err, errRevealAuthorGone) {
			t.Errorf("its author could not be read: %v, which pauses the rule for good", err)
		}
	})
	set := store.RevealRuleSet{ID: idgen.New("rvs-"), Name: "set", RuleIDs: []string{rule.ID}, Enabled: true}

	f.exec(`UPDATE users SET active = false WHERE id = $1`, gone.ID)
	if _, _, err := s.dispatchRevealRule(ctx, rule, nil, false, false); !errors.Is(err, errRevealAuthorGone) {
		t.Fatalf("a rule whose author left: %v", err)
	}
	// Turned on through a rule set, it is adopted as well.
	if _, err := s.applyRevealRuleSet(auth.WithUser(ctx, f.author), set); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.st.GetRevealRule(ctx, rule.ID); got.CreatedBy != f.author.Username {
		t.Errorf("turned on through a rule set: runs as %q, want %q", got.CreatedBy, f.author.Username)
	}
	f.exec(`UPDATE reveal_rules SET created_by = $2 WHERE id = $1`, rule.ID, gone.Username)
	got := save(f.author, rule.ID)
	if got.CreatedBy != f.author.Username {
		t.Errorf("saved after its author left: runs as %q, want %q", got.CreatedBy, f.author.Username)
	}
	if _, _, err := s.dispatchRevealRule(ctx, got, nil, false, false); err != nil {
		t.Errorf("saved again under an active account: %v", err)
	}
}

// A policy or a ceiling on a group that does not exist never applied, or
// held a module to nothing, and nobody was told.
func TestAccessRulesNeedGroupsThatExist(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	name := idgen.New("policy-")
	body := func(group string) string {
		return `{"name":"` + name + `","module":"evidence","group_ids":["` + group + `"],"enabled":false}`
	}
	if rec := ask(s.handleSaveApprovalPolicy, f.author, "POST", "/api/approval-policies", body("cgrp-typo")); rec.Code != 400 || !strings.Contains(rec.Body.String(), "unknown group cgrp-typo") {
		t.Errorf("a policy on an unknown group: %d %s", rec.Code, rec.Body)
	}
	if err := f.st.DeleteActionGroup(ctx, "evidence"); err != nil {
		t.Fatal(err)
	}
	if rec := ask(s.handleSaveActionGroup, f.author, "POST", "/api/action-groups", `{"module":"evidence","group_ids":["cgrp-typo"],"enabled":false}`); rec.Code != 400 || !strings.Contains(rec.Body.String(), "unknown group cgrp-typo") {
		t.Errorf("a ceiling on an unknown group: %d %s", rec.Code, rec.Body)
	}
	g, err := f.st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: idgen.New("cgrp-"), Name: idgen.New("g-"), Kind: "static", MatchMode: "all"})
	if err != nil {
		t.Fatal(err)
	}
	rec := ask(s.handleSaveApprovalPolicy, f.author, "POST", "/api/approval-policies", body(g.ID))
	var pol store.ApprovalPolicy
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &pol) != nil {
		t.Fatalf("a policy on a group that exists: %d %s", rec.Code, rec.Body)
	}
	t.Cleanup(func() { _ = f.st.DeleteApprovalPolicy(context.Background(), pol.ID) })
	// Its group deleted since, a policy can still be renamed or turned off.
	f.exec(`DELETE FROM computer_groups WHERE id = $1`, g.ID)
	if rec := ask(s.handleSaveApprovalPolicy, f.author, "PUT", "/api/approval-policies/"+pol.ID, body(g.ID), "id", pol.ID); rec.Code != 200 {
		t.Errorf("a policy that keeps its deleted group: %d %s", rec.Code, rec.Body)
	}
}

func TestAdminGroupSaysSCIMProvisionedIt(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	want := map[string]bool{}
	for _, managed := range []bool{true, false} {
		g, err := f.st.CreateGroup(ctx, idgen.New("grp-"), "", idgen.New("team-"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteGroup(context.Background(), g.ID) })
		if managed {
			if err := f.st.MarkGroupSCIMManaged(ctx, g.ID); err != nil {
				t.Fatal(err)
			}
		}
		want[g.ID] = managed
	}
	var out struct {
		Groups []struct {
			ID   string `json:"id"`
			SCIM *bool  `json:"scim_managed"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(ask(s.handleListGroups, f.author, "GET", "/api/admin/groups", "").Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	for _, g := range out.Groups {
		if managed, mine := want[g.ID]; mine {
			delete(want, g.ID)
			if g.SCIM == nil || *g.SCIM != managed {
				t.Errorf("group without an external ID: scim_managed %v, want %v", g.SCIM, managed)
			}
		}
	}
	if len(want) > 0 {
		t.Errorf("not listed: %v", want)
	}
}

// An export of a saved query that is not there failed every run and was
// saved all the same.
func TestExportNeedsItsSavedQuery(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	q, err := f.st.UpsertSavedQuestion(ctx, store.SavedQuestion{ID: idgen.New("sq-"), Name: idgen.New("q-"), Get: []string{"hostname"}, Where: json.RawMessage(`[]`), MatchAll: true})
	if err != nil {
		t.Fatal(err)
	}
	name := idgen.New("export-")
	body := func(question string) string {
		return `{"name":"` + name + `","source":"question","saved_question_id":"` + question + `","destination":"file","target":"x/","enabled":false}`
	}
	for _, id := range []string{"", "sq-none"} {
		if rec := ask(s.handleUpsertExport, f.author, "POST", "/api/connect/exports", body(id)); rec.Code != 400 || !strings.Contains(rec.Body.String(), "saved query") {
			t.Errorf("saved query %q: %d %s", id, rec.Code, rec.Body)
		}
	}
	rec := ask(s.handleUpsertExport, f.author, "POST", "/api/connect/exports", body(q.ID))
	var x store.ExportConfig
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &x) != nil {
		t.Fatalf("export: %d %s", rec.Code, rec.Body)
	}
	t.Cleanup(func() { _ = f.st.DeleteExportConfig(context.Background(), x.ID) })
	if !hasAudit(t, s, "connect.export_save", name) {
		t.Error("saving an export is not in the audit log")
	}
	// Its query deleted since, an export can still be turned off.
	f.exec(`DELETE FROM saved_questions WHERE id = $1`, q.ID)
	if rec := ask(s.handleUpsertExport, f.author, "PUT", "/api/connect/exports/"+x.ID, body(q.ID), "id", x.ID); rec.Code != 200 {
		t.Errorf("an export that keeps its deleted query: %d %s", rec.Code, rec.Body)
	}
	if rec := ask(s.handleDeleteExport, f.author, "DELETE", "/api/connect/exports/"+x.ID, "", "id", x.ID); rec.Code != 204 || !hasAudit(t, s, "connect.export_delete", name) {
		t.Errorf("delete: %d, in the audit log %v", rec.Code, hasAudit(t, s, "connect.export_delete", name))
	}
}

func TestDeletingAnIndicatorIsAudited(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ioc, err := f.st.UpsertIOC(context.Background(), store.IOC{ID: idgen.New("ioc-"), Name: idgen.New("miner-"), Kind: "process_name", Value: idgen.New("p"), Severity: "warning"})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 { // the second finds nothing, and is no error
		if rec := ask(s.handleDeleteIOC, f.author, "DELETE", "/api/hunt/iocs/"+ioc.ID, "", "id", ioc.ID); rec.Code != 204 {
			t.Fatalf("delete: %d %s", rec.Code, rec.Body)
		}
	}
	if !hasAudit(t, s, "hunt.ioc.delete", ioc.Name) {
		t.Error("deleting an indicator is not in the audit log")
	}
}

// An endpoint deleted from the inventory stays in a static group's list. It
// is nobody's to manage, so it does not stop a limited user from changing
// the group; an ID that was not in it still does.
func TestLimitedUserChangesAGroupWithADeletedEndpoint(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	group := func(ids ...string) *store.ComputerGroup {
		g, err := f.st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: idgen.New("cgrp-"), Name: idgen.New("g-"), Kind: "static", MatchMode: "all", MemberIDs: ids})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _, _ = f.st.DeleteComputerGroupAndOrphans(context.Background(), g.ID) })
		return g
	}
	rights := group(f.ids[0])
	role, err := f.st.CreateRole(ctx, idgen.New("role-"), idgen.New("r-"), "", []string{auth.PermFleetRead, auth.PermGroupsManage}, []string{rights.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteRole(context.Background(), role.ID) })
	u, err := f.st.CreateLocalUser(ctx, idgen.New("usr-"), idgen.New("limited-"), "", "limited")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteUser(context.Background(), u.ID) })
	if err := f.st.AssignUserRole(ctx, u.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	g := group(f.ids[0], "agt-deleted")
	save := func(ids ...string) (int, string) {
		raw, _ := json.Marshal(map[string]any{"name": g.Name, "kind": "static", "match_mode": "all", "member_ids": ids})
		rec := ask(s.handleUpsertComputerGroup, u, "PUT", "/api/groups/"+g.ID, string(raw), "id", g.ID)
		return rec.Code, rec.Body.String()
	}
	for _, refused := range [][]string{{f.ids[0], f.ids[1]}, {f.ids[0], "agt-deleted", "agt-other"}} {
		if code, body := save(refused...); code != 403 {
			t.Errorf("members %v: %d %s, want 403", refused, code, body)
		}
	}
	for _, allowed := range [][]string{{f.ids[0], "agt-deleted"}, {f.ids[0]}} {
		if code, body := save(allowed...); code != 200 {
			t.Errorf("members %v: %d %s, want 200", allowed, code, body)
		}
	}
	if code, _ := save(f.ids[0], "agt-deleted"); code != 403 {
		t.Errorf("a deleted endpoint put back: %d, want 403", code)
	}
}
