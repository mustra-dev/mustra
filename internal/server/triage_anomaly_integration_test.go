package server

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// An anomaly becomes one item about its endpoint, only for somebody who may
// see that endpoint, and the item's context lists what is open there.
func TestTriageFromAnomaly(t *testing.T) {
	h := newTriageHarness(t)
	op := h.user(auth.PermAlertsTriage, auth.PermFleetRead)
	web := h.agent("tri-anom-"+h.tag, "")
	id := idgen.New("anm-")
	now := time.Now().UTC().Truncate(time.Second)
	if ok, err := h.st.OpenAnomaly(h.ctx, store.Anomaly{ID: id, AgentID: web, Metric: "disk", Direction: "high", StartedAt: now.Add(-time.Hour), LastSeenAt: now,
		BaselineMedian: 40, BaselineMAD: 1, Value: 96, PeakValue: 97, PeakZ: 12, Severity: "high", Score: 9, Change: "Install Foo 2.0"}); err != nil || !ok {
		t.Fatalf("open anomaly: %v %v", ok, err)
	}
	pv := map[string]string{"id": id}
	var got, again triageItemResponse
	if code := h.call(h.s.handleAnomalyToTriage, op, "POST", "/x", "", pv, &got); code != http.StatusCreated {
		t.Fatalf("anomaly → triage: %d", code)
	}
	it := got.Item
	if it.Source != "anomaly" || it.AgentID != web || it.ExternalRef != id || !strings.HasSuffix(it.Title, "above normal") ||
		!strings.Contains(it.Description, "97% at its peak; 34.1–45.9% is normal") || !strings.Contains(it.Description, "/anomalies?id="+id) || !strings.Contains(it.Description, "Install Foo 2.0") {
		t.Errorf("item = %+v", it)
	}
	h.call(h.s.handleAnomalyToTriage, op, "POST", "/x", "", pv, &again)
	if again.Created || again.Item.ID != it.ID {
		t.Error("sending the anomaly again made another item")
	}
	var cx triageContextResponse
	h.call(h.s.handleTriageContext, op, "GET", "/x", "", map[string]string{"id": it.ID}, &cx)
	if len(cx.Anomalies) != 1 || cx.Anomalies[0].ID != id {
		t.Errorf("open anomalies = %+v", cx.Anomalies)
	}

	if code := h.call(h.s.handleAnomalyToTriage, op, "POST", "/x", "", map[string]string{"id": "anm-none"}, nil); code != http.StatusNotFound {
		t.Errorf("unknown anomaly: %d", code)
	}
	// Managing only another endpoint, this one's anomaly does not exist.
	group := staticGroup(t, h.st, "elsewhere", h.agent("tri-else-"+h.tag, ""))
	role, err := h.st.CreateRole(h.ctx, idgen.New("role-"), idgen.New("anom-role-"), "", []string{auth.PermAlertsTriage, auth.PermFleetRead}, []string{group})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.st.DeleteRole(context.Background(), role.ID) })
	scoped, err := h.st.CreateLocalUser(h.ctx, idgen.New("usr-"), idgen.New("scoped-"), "", "triage test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.st.DeleteUser(context.Background(), scoped.ID) })
	if err := h.st.AssignUserRole(h.ctx, scoped.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	if code := h.call(h.s.handleAnomalyToTriage, scoped, "POST", "/x", "", pv, nil); code != http.StatusNotFound {
		t.Errorf("outside the management rights: %d, want 404", code)
	}
	// Closed, it leaves the context but the item stays.
	if err := h.st.CloseAnomaly(h.ctx, id, now, false); err != nil {
		t.Fatal(err)
	}
	cx = triageContextResponse{}
	h.call(h.s.handleTriageContext, op, "GET", "/x", "", map[string]string{"id": it.ID}, &cx)
	if len(cx.Anomalies) != 0 {
		t.Errorf("a closed anomaly is still listed: %+v", cx.Anomalies)
	}
}
