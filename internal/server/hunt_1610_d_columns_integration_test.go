package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestDashboardColumnsOfEveryRow(t *testing.T) {
	s, st, _ := rolloutFixture(t)
	ctx := context.Background()
	attr := store.AssetAttribute{ID: idgen.New("attr-"), Name: "late_" + idgen.New("")[:8], Label: "Late", Kind: "text"}
	if err := st.UpsertAssetAttribute(ctx, attr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteAssetAttribute(ctx, attr.ID) })
	prefix := idgen.New("zz-")
	var last string
	for i := range 210 {
		last = fmt.Sprintf("%s-%03d", prefix, i)
		if err := st.UpsertOnRegister(ctx, last, proto.AgentInfo{Hostname: last, OS: "linux", Arch: "amd64", Version: "1.0.0"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteAgent(ctx, fmt.Sprintf("%s-%03d", prefix, i)) })
	}
	list, err := st.ListAgents(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// On the last of them in the order the rows come in.
	if err := st.SetAssetAttributeValue(ctx, list[len(list)-1].AgentID, attr.ID, "x", "test"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	s.handleDashboardColumns(rec, httptest.NewRequest("GET", "/api/dashboards/columns?source=endpoints", nil))
	var out dashboardColumnsResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !slices.Contains(out.Columns, "attr_"+attr.Name) {
		t.Errorf("%d rows, columns %v (%v)", out.Rows, out.Columns, err)
	}
}
