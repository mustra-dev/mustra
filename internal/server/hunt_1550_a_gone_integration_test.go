package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// A retired endpoint answers no check any more: its last failures were counted
// in Comply, Enforce and their exports for ever. Its own page keeps them.
func TestRetiredEndpointsAreNotInComplianceNumbers(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := t.Context()
	retired, kept := f.ids[0], f.ids[1]
	pol := idgen.New("pol-")
	if err := f.st.UpsertCompliancePolicy(ctx, store.CompliancePolicy{ID: pol, Name: pol, Checks: json.RawMessage(`[]`)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteCompliancePolicy(context.Background(), pol) })
	enf := idgen.New("enf-")
	if err := f.st.UpsertEnforcePolicy(ctx, store.EnforcePolicy{ID: enf, Name: enf, Mode: "report", Enabled: true, Settings: json.RawMessage(`[]`), UpdatedBy: f.author.Username}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteEnforcePolicy(context.Background(), enf) })
	for _, id := range f.ids[:2] {
		if err := f.st.ReplaceComplianceResults(ctx, id, pol, []store.ComplianceResult{{AgentID: id, PolicyID: pol, CheckID: "1", Title: "sshd " + pol, Severity: "high", State: "fail", CheckedAt: time.Now()}}); err != nil {
			t.Fatal(err)
		}
		if _, err := f.st.RecordEnforceResult(ctx, store.EnforceResult{AgentID: id, PolicyID: enf, SettingID: "1", Name: "sshd", Severity: "high", State: "failing", CheckedAt: time.Now()}, nil); err != nil {
			t.Fatal(err)
		}
	}
	hosts := map[string]string{}
	agents, err := f.st.ListAgents(ctx, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range agents {
		hosts[a.AgentID] = a.Hostname
	}
	check := func(when string, want bool) {
		t.Helper()
		got := map[string]string{
			"results":             f.ask(s, "/api/compliance/results", nil),
			"report":              f.ask(s, "/api/compliance/report.csv?policy_id="+pol, nil),
			"enforce":             f.ask(s, "/api/enforce/results?policy="+enf, nil),
			"AI clients":          "",
			"tallies":             "",
			"Connect: compliance": "",
			"Connect: enforce":    "",
		}
		tallies, _, err := s.complianceTallies(ctx, "")
		if err != nil {
			t.Fatal(err)
		}
		for k := range tallies {
			got["tallies"] += k.agentID + " "
		}
		act, err := f.st.ComplianceResultsToAct(ctx, "", nil, 1000)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range act {
			got["AI clients"] += r.AgentID + " "
		}
		for _, source := range []string{string(sourceCompliance), string(sourceEnforce)} {
			rows, _, err := s.runExport(ctx, store.ExportConfig{Source: source})
			if err != nil {
				t.Fatal(err)
			}
			b, _ := json.Marshal(rows)
			got["Connect: "+source] = string(b)
		}
		for where, text := range got {
			name := func(id string) string {
				if where == "report" {
					return hosts[id]
				}
				return id
			}
			if strings.Contains(text, name(retired)) != want {
				t.Errorf("%s: %s has the endpoint = %v", when, where, !want)
			}
			if !strings.Contains(text, name(kept)) {
				t.Errorf("%s: %s lost an endpoint of the fleet", when, where)
			}
		}
	}
	check("managed", true)
	f.retire(retired)
	check("retired", false)
	if own := f.ask(s, "/api/compliance/report.csv?agent_id="+retired, nil); !strings.Contains(own, "sshd") {
		t.Errorf("the retired endpoint's own report: %s", own)
	}
	if tallies, _, err := s.complianceTallies(ctx, retired); err != nil || len(tallies) != 1 {
		t.Errorf("the retired endpoint's own numbers: %v %v", tallies, err)
	}
	if err := f.st.SetAgentManaged(ctx, retired, true, ""); err != nil {
		t.Fatal(err)
	}
	check("restored", true)
}
