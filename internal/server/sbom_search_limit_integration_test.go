package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// The version and "vulnerable" filters see every component, however many there
// are, and a vulnerable one is on the first page however rare it is.
func TestComponentSearchReachesEveryComponent(t *testing.T) {
	s, st, agents := rolloutFixture(t)
	ctx := context.Background()
	prefix := idgen.New("lib-")
	rows := make([]store.SBOMComponentRow, 0, 50_002)
	for i := range 50_001 {
		rows = append(rows, store.SBOMComponentRow{Ecosystem: "npm", Name: fmt.Sprintf("%s-%06d", prefix, i), Version: "1.0.0", Path: "/srv/a", Kind: "library"})
	}
	last := prefix + "-zz"
	rows = append(rows, store.SBOMComponentRow{Ecosystem: "npm", Name: last, Version: "9.9.9", Path: "/srv/a", Kind: "library"})
	if err := st.ReplaceAgentSBOM(ctx, store.SBOMScan{AgentID: agents[0], ScannedAt: time.Now(), StreamAt: time.Now()}, rows); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplaceAgentVulnerabilities(ctx, agents[0], []store.AgentVulnerability{{AgentID: agents[0], PackageName: last, PackageVersion: "9.9.9",
		VulnID: idgen.New("GHSA-"), Severity: "high", CheckedAt: time.Now(), Source: vulnSourceSBOM, Ecosystem: "npm"}}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		filter string
		more   bool
	}{{"", true}, {"&vulnerable=true", false}, {"&version=9.9.9", false}, {"&version=>=1.0.0", true}} {
		rec := httptest.NewRecorder()
		s.handleSBOMSearch(rec, httptest.NewRequest("GET", "/api/sbom/components?limit=5&q="+prefix+c.filter, nil))
		var got sbomSearchResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("%q: %v: %s", c.filter, err, rec.Body)
		}
		if len(got.Components) == 0 || got.Components[0].Name != last || got.Components[0].Vulns != 1 {
			t.Errorf("%q: the vulnerable component is not first: %+v", c.filter, got.Components)
		}
		if got.More != c.more {
			t.Errorf("%q: more = %v, want %v", c.filter, got.More, c.more)
		}
	}
}
