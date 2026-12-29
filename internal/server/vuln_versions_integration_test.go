package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// An endpoint with two vulnerable versions of one library has one finding
// that names both: totals on the Risk page, in reports and for an incident
// do not double. A finding the distribution ruled out is in none of them.
func TestTwoVulnerableVersionsAreOneFinding(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	agent, lib, vuln := f.ids[0], idgen.New("lib-"), idgen.New("GHSA-")
	row := func(pkg, version, id string, suppressed bool) store.AgentVulnerability {
		return store.AgentVulnerability{AgentID: agent, PackageName: pkg, PackageVersion: version, VulnID: id, Severity: "critical",
			CheckedAt: time.Now(), Source: vulnSourceSBOM, Ecosystem: "Maven", Suppressed: suppressed}
	}
	if err := f.st.ReplaceAgentVulnerabilities(ctx, agent, []store.AgentVulnerability{
		row(lib, "2.14.1", vuln, false), row(lib, "2.15.0", vuln, false), row(lib, "2.13.0", vuln, true),
		row(lib+"-ruled-out", "1", vuln, true)}); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	s.handleRiskSummary(rec, httptest.NewRequest("GET", "/api/risk", nil))
	var risk struct {
		Vulnerabilities []riskVulnRow      `json:"vulnerabilities"`
		Agents          []riskAgentSummary `json:"agents"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &risk); err != nil {
		t.Fatalf("%v: %s", err, rec.Body)
	}
	var got []string
	for _, v := range risk.Vulnerabilities {
		if v.AgentID == agent {
			got = append(got, v.PackageName+" "+v.PackageVersion)
		}
	}
	if len(got) != 1 || got[0] != lib+" 2.14.1, 2.15.0" {
		t.Errorf("the Risk page lists %q", got)
	}
	for _, a := range risk.Agents {
		if a.AgentID == agent && (a.VulnCount != 1 || a.CriticalCount != 1) {
			t.Errorf("the Risk page counts %+v", a)
		}
	}

	rows, _, err := s.runExport(ctx, store.ExportConfig{Source: string(sourceFindings)})
	if err != nil {
		t.Fatal(err)
	}
	if mine := filterRows(rows, "agent_id", agent); len(mine) != 1 {
		t.Errorf("a report has %d findings: %v", len(mine), mine)
	}

	counts, err := f.st.EndpointVulnerabilityCounts(ctx, agent)
	if err != nil || len(counts) != 1 || counts[0].Count != 1 {
		t.Errorf("an incident counts %+v, %v", counts, err)
	}
}
