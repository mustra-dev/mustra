package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// Revoking an approval ends the entitlement it gave, and the request says
// both who granted it and who took it back.
func TestRevokeCatalogRequest(t *testing.T) {
	f := newCatalogDecideFixture(t)
	ctx := context.Background()
	// Offered to a group the endpoint is not in, so only an approval
	// entitles it.
	p, err := f.st.GetSoftwarePackage(ctx, f.pkg)
	if err != nil {
		t.Fatal(err)
	}
	p.Enabled, p.GroupIDs = true, []string{staticGroup(t, f.st, "revoke")}
	if _, err := f.st.UpsertSoftwarePackage(ctx, *p); err != nil {
		t.Fatal(err)
	}
	item := func() proto.SelfServiceItem {
		t.Helper()
		reply := f.s.selfServiceState(ctx, f.agent)
		for _, it := range reply.Items {
			if it.ID == f.pkg {
				return it
			}
		}
		t.Fatalf("the package is not in the window: %+v", reply)
		return proto.SelfServiceItem{}
	}
	revoker := &store.User{ID: idgen.New("usr-"), Username: idgen.New("catalog-revoker-"), IsAdmin: true, Active: true}
	revoke := func(id string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/catalog/requests/"+id+"/revoke", nil)
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		f.s.handleRevokeCatalogRequest(w, r.WithContext(auth.WithUser(r.Context(), revoker)))
		return w
	}

	// Asked and approved twice: revoking one must not leave the other.
	id, twin := f.request(t), f.request(t)
	if w := revoke(id); w.Code != http.StatusConflict {
		t.Fatalf("revoking a pending request: %d", w.Code)
	}
	f.decide(t, id, "approved")
	f.decide(t, twin, "approved")
	if !item().Entitled {
		t.Fatal("the approval gave no entitlement")
	}
	if w := revoke(id); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"revoked"`) {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	// What any agent, however old, is told: not entitled, may ask.
	if it := item(); it.Entitled || it.Pending || !it.CanRequest {
		t.Fatalf("after the revocation: %+v", it)
	}
	if reply := f.s.selfServiceInstall(ctx, f.agent, proto.SelfServiceRequest{ItemID: f.pkg}); reply.OK || !strings.Contains(reply.Error, "entitled") {
		t.Fatalf("install after the revocation: %+v", reply)
	}
	got, err := f.st.GetCatalogRequest(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "revoked" || got.DecidedBy != f.user.Username || got.DecidedAt == nil || got.RevokedBy != revoker.Username || got.RevokedAt == nil {
		t.Fatalf("history: %+v", got)
	}
	evs, err := f.st.ListAuditEvents(ctx, "catalog_request.revoked", revoker.Username, "", 10)
	if err != nil || len(evs) != 1 || evs[0].AgentID != f.agent || !strings.Contains(evs[0].Detail, f.user.Username) {
		t.Fatalf("audit: %+v %v", evs, err)
	}
	if w := revoke(id); w.Code != http.StatusConflict {
		t.Errorf("revoking twice: %d", w.Code)
	}
	if w := f.decide(t, id, "approved"); w.Code != http.StatusConflict {
		t.Errorf("approving a revoked request again: %d", w.Code)
	}
	if w := revoke("creq-gone"); w.Code != http.StatusNotFound {
		t.Errorf("unknown request: %d", w.Code)
	}

	// The person can ask again, and that is a new decision.
	again := f.request(t)
	if !item().Pending {
		t.Error("the new request is not shown as pending")
	}
	f.decide(t, again, "approved")
	if !item().Entitled {
		t.Error("a new approval did not entitle the endpoint")
	}
}

// Revoking needs deploy.manage, like approving.
func TestRevokeCatalogRequestNeedsDeployManage(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	reader, _ := f.person(nil, auth.PermFleetRead)
	if rec := serveGated(s, "POST /api/catalog/requests/{id}/revoke", "POST", "/", "", reader, map[string]string{"id": "creq-x"}); rec.Code != http.StatusForbidden {
		t.Fatalf("a reader may revoke: %d", rec.Code)
	}
}
