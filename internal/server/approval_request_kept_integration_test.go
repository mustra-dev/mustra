package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A parked request kept only some of its path and none of its query: an
// approved Intune restart failed for want of its action, and an approved
// downgrade ran as an ordinary update.
func TestApprovedRequestIsTheOneThatWasAsked(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	who, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
	policy := store.ApprovalPolicy{ID: idgen.New("ap-"), Name: "asked", Module: "deploy", Enabled: true,
		GroupIDs: []string{staticGroup(t, f.st, "approval", f.ids...)}}
	if err := f.st.UpsertApprovalPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteApprovalPolicy(ctx, policy.ID) })

	graph := connectFakeGraph(t, f, s)
	if err := f.st.ReplaceEntraDevices(ctx, []store.EntraDevice{{Key: "k", IntuneID: "intune-7", Name: "pc", AgentID: f.ids[0]}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.ReplaceEntraDevices(ctx, nil) })

	approve := func(route, path string, pv map[string]string) store.ApprovalRequest {
		t.Helper()
		if rec := serveGated(s, route, "POST", path, "", who, pv); rec.Code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body)
		}
		list, err := f.st.ListApprovalRequests(ctx, "pending", 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range list {
			if l.RequestedBy != who.Username {
				continue
			}
			req, err := f.st.GetApprovalRequest(ctx, l.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.st.DecideApprovalRequest(ctx, req.ID, "approved", "somebody", ""); err != nil {
				t.Fatal(err)
			}
			approveAndRun(t, s, *req)
			done, err := f.st.GetApprovalRequest(ctx, req.ID)
			if err != nil {
				t.Fatal(err)
			}
			return *done
		}
		t.Fatal("nothing was parked")
		return store.ApprovalRequest{}
	}

	done := approve("POST /api/agents/{id}/intune/{action}", "/api/agents/"+f.ids[0]+"/intune/restart",
		map[string]string{"id": f.ids[0], "action": "restart"})
	if done.State != "approved" || len(*graph) != 1 || !strings.HasSuffix((*graph)[0], "/intune-7/rebootNow") {
		t.Errorf("Intune restart: %s %q, asked Graph for %v", done.State, done.Outcome, *graph)
	}
	if !strings.Contains(done.Summary, f.ids[0]) || !strings.Contains(done.Summary, "restart") {
		t.Errorf("the approver is not told what: %q", done.Summary)
	}

	done = approve("POST /api/agents/{id}/update", "/api/agents/"+f.ids[1]+"/update?allow_downgrade=1", map[string]string{"id": f.ids[1]})
	if !strings.Contains(done.Summary, "allow_downgrade") {
		t.Errorf("the approver is not told it is a downgrade: %q", done.Summary)
	}
	if rows := f.auditRows("agent.update", f.ids[1]); len(rows) != 1 || !strings.Contains(strings.ReplaceAll(rows[0].Detail, " ", ""), `"downgrade":true`) {
		t.Errorf("replayed as: %+v", rows)
	}
}
