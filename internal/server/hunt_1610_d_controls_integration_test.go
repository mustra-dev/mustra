package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestControlsReportSaysWhatItCannotRead(t *testing.T) {
	s, st, _ := rolloutFixture(t)
	ctx := context.Background()
	id := idgen.New("cis-")
	if err := st.UpsertCompliancePolicy(ctx, store.CompliancePolicy{ID: id, Name: "Broken", OS: "linux", Source: "test", Checks: json.RawMessage(`{"not":"a list"}`)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteCompliancePolicy(ctx, id) })
	rec := httptest.NewRecorder()
	s.handleComplianceControlsCSV(rec, httptest.NewRequest("GET", "/api/compliance/controls.csv?policy_id="+id, nil))
	if rec.Code != 500 {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}
