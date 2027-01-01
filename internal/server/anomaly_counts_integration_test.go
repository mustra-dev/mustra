package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// Counted as waiting for somebody although they were over, and pushed off
// the list by newer ones that were.
func TestAnomalyCountsAreOfTheOpenOnes(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	pool := testPool(t)
	add := func(id, metric string, ago time.Duration, ended, acked bool) {
		t.Helper()
		at := time.Now().Add(-ago)
		if _, err := st.OpenAnomaly(t.Context(), store.Anomaly{ID: id, AgentID: ids[0], Metric: metric, Direction: "high", StartedAt: at, LastSeenAt: at, Severity: "low"}); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(t.Context(), `UPDATE anomalies SET ended_at = CASE WHEN $2 THEN now() END, acknowledged_at = CASE WHEN $3 THEN now() END WHERE id = $1`, id, ended, acked); err != nil {
			t.Fatal(err)
		}
	}
	add(idgen.New("an-"), "cpu", time.Hour, true, true)
	open := idgen.New("an-")
	add(open, "cpu", 48*time.Hour, false, true)
	admin := &store.User{ID: "u-a", Username: "a", Active: true, IsAdmin: true}
	var resp listAnomaliesResponse
	get := func() {
		t.Helper()
		w := callSaveUser(s.handleListAnomalies, admin, "GET", "/api/anomalies?state=all&agent="+ids[0], "")
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	get()
	if len(resp.Anomalies) != 2 || resp.Acknowledged != 1 {
		t.Errorf("%d listed, %d acknowledged; want 2 and the open one", len(resp.Anomalies), resp.Acknowledged)
	}
	if len(resp.Anomalies) > 0 && resp.Anomalies[0].ID != open {
		t.Error("the open one is not first")
	}
	sup := store.AnomalySuppression{ID: idgen.New("as-"), Metric: "cpu", Reason: "r", CreatedBy: "a"}
	if err := st.CreateAnomalySuppression(t.Context(), sup); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(context.Background(), `DELETE FROM anomaly_suppressions WHERE id = $1`, sup.ID)
	})
	get()
	if resp.Suppressed != 1 {
		t.Errorf("%d suppressed, want the open one", resp.Suppressed)
	}
}
