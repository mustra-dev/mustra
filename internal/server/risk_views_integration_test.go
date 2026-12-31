package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// The views of the Risk page's route say the same as the full list.
func TestRiskViewsAgree(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	ctx := context.Background()
	lib, vuln, other := idgen.New("lib-"), idgen.New("CVE-"), idgen.New("CVE-")
	row := func(agent, pkg, version, id, severity string, suppressed bool) store.AgentVulnerability {
		return store.AgentVulnerability{AgentID: agent, PackageName: pkg, PackageVersion: version, VulnID: id, Severity: severity, Suppressed: suppressed}
	}
	for agent, rows := range map[string][]store.AgentVulnerability{
		ids[0]: {row(ids[0], lib, "1", vuln, "critical", false), row(ids[0], lib, "2", vuln, "critical", false), row(ids[0], lib+"-dev", "1", vuln, "critical", false),
			row(ids[0], lib, "1", other, "", false), row(ids[0], lib, "1", vuln+"-out", "high", true), row(ids[0], lib, "2", vuln+"-out", "high", true),
			row(ids[0], lib, "1", vuln+"-half", "high", true), row(ids[0], lib, "2", vuln+"-half", "high", false)},
		ids[1]: {row(ids[1], lib, "1", vuln, "critical", false), row(ids[1], lib, "1", vuln+"-out", "high", true)},
	} {
		if err := st.ReplaceAgentVulnerabilities(ctx, agent, rows); err != nil {
			t.Fatal(err)
		}
	}
	get := func(query string) riskSummaryResponse {
		t.Helper()
		rec := httptest.NewRecorder()
		s.handleRiskSummary(rec, httptest.NewRequest("GET", "/api/risk?"+query, nil))
		var out riskSummaryResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); rec.Code != 200 || err != nil {
			t.Fatalf("%s: %d %v %s", query, rec.Code, err, rec.Body)
		}
		return out
	}
	full, grouped := get(""), get("view=grouped")
	if len(grouped.Vulnerabilities) != 0 || len(full.Grouped) != 0 {
		t.Error("one view carries the other's list")
	}
	if !reflect.DeepEqual(full.Agents, grouped.Agents) || !reflect.DeepEqual(full.SeverityCounts, grouped.SeverityCounts) || full.Suppressed != grouped.Suppressed {
		t.Error("the views count differently")
	}
	// Home draws three short charts, which took the whole grouped list.
	overview := get("view=overview")
	if len(overview.Vulnerabilities) != 0 || len(overview.Grouped) != 0 {
		t.Error("the overview lists vulnerabilities")
	}
	if !reflect.DeepEqual(full.Agents, overview.Agents) || !reflect.DeepEqual(full.SeverityCounts, overview.SeverityCounts) || full.Suppressed != overview.Suppressed {
		t.Error("the overview counts differently")
	}
	found := map[string]int{}
	for _, r := range full.Vulnerabilities {
		found[r.PackageName]++
	}
	if n := len(overview.TopPackages); n == 0 || n > riskTopPackages {
		t.Errorf("%d packages in the overview", n)
	}
	for i, p := range overview.TopPackages {
		if p.Count != found[p.Name] || i > 0 && p.Count > overview.TopPackages[i-1].Count {
			t.Errorf("package %d is %+v, found %d times", i, p, found[p.Name])
		}
	}
	if len(full.TopPackages)+len(grouped.TopPackages) != 0 {
		t.Error("another view carries the overview's packages")
	}
	at := slices.IndexFunc(grouped.Grouped, func(g riskVulnGroup) bool { return g.VulnID == vuln })
	if at < 0 {
		t.Fatalf("%s is not in the grouped view", vuln)
	}
	g := grouped.Grouped[at]
	var hosts []string
	for _, i := range g.Endpoints {
		hosts = append(hosts, grouped.Agents[i].AgentID)
	}
	slices.Sort(hosts)
	if want := slices.Sorted(slices.Values(ids[:2])); !slices.Equal(hosts, want) {
		t.Errorf("affected endpoints %v, want %v", hosts, want)
	}
	if want := []riskPackageCount{{lib, 2}, {lib + "-dev", 1}}; !reflect.DeepEqual(g.Packages, want) {
		t.Errorf("packages %v, want %v", g.Packages, want)
	}

	rowsOf := func(rows []riskVulnRow, keep func(riskVulnRow) bool) []riskVulnRow {
		out := []riskVulnRow{}
		for _, r := range rows {
			if keep(r) {
				out = append(out, r)
			}
		}
		return out
	}
	one := get("agent_id=" + ids[0])
	if want := rowsOf(full.Vulnerabilities, func(r riskVulnRow) bool { return r.AgentID == ids[0] }); len(want) != 4 || !reflect.DeepEqual(one.Vulnerabilities, want) {
		t.Errorf("one endpoint lists\n%v\nwant\n%v", one.Vulnerabilities, want)
	}
	// Out for both its versions: one finding. The half of another is open.
	if one.Suppressed != 1 || one.SeverityCounts["unknown"] != 1 {
		t.Errorf("one endpoint counts %d ruled out, %v", one.Suppressed, one.SeverityCounts)
	}
	if got := get("vuln_id=" + url.QueryEscape(vuln)); !reflect.DeepEqual(got.Vulnerabilities, rowsOf(full.Vulnerabilities, func(r riskVulnRow) bool { return r.VulnID == vuln })) || len(got.Agents) != 2 {
		t.Errorf("one vulnerability lists %v", got.Vulnerabilities)
	}
	if got := get("vuln_id=" + url.QueryEscape("' OR true --")); len(got.Vulnerabilities) != 0 || got.Suppressed != 0 {
		t.Errorf("an unknown vulnerability lists %v", got.Vulnerabilities)
	}

	counts, err := st.CountVulnsByAgent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range full.Agents {
		if c := counts[a.AgentID]; c.All != a.VulnCount || c.Severe != a.CriticalCount+a.HighCount {
			t.Errorf("%s: counted %+v, listed %+v", a.Hostname, c, a)
		}
	}
	aside, err := st.ListSetAsideByDistribution(ctx)
	if err != nil || !slices.ContainsFunc(aside, func(v store.AgentVulnerability) bool {
		return v.AgentID == ids[1] && v.VulnID == vuln+"-out" && v.PackageVersion == "1"
	}) || slices.ContainsFunc(aside, func(v store.AgentVulnerability) bool { return v.VulnID == vuln }) {
		t.Errorf("set aside: %v, %v", aside, err)
	}

	rec := httptest.NewRecorder()
	s.handleRiskSummary(rec, httptest.NewRequest("GET", "/api/risk?view=flat", nil))
	if rec.Code != 400 || !strings.Contains(rec.Body.String(), "grouped") {
		t.Errorf("an unknown view answers %d %s", rec.Code, rec.Body)
	}
}
