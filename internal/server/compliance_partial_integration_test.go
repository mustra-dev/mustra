package server

import (
	"context"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// An agent that restarts during a scan used to answer with the checks it got
// to, and storing those removed the results of all the others.
func TestAnUnfinishedComplianceRunKeepsTheLastResults(t *testing.T) {
	f, policy, _ := complianceFixture(t)
	p := policy("Partial " + f.host)
	checks := []proto.ComplianceCheck{{ID: "1", Title: "One"}, {ID: "2", Title: "Two"}}
	target := []store.AgentRecord{{AgentID: f.agent, Hostname: f.host}}
	run := func(reply string) map[string]string {
		t.Helper()
		f.s.agentRequest = func(context.Context, string, []byte) ([]byte, error) { return []byte(reply), nil }
		f.s.runCompliance(f.ctx, p, checks, target)
		rows, err := f.st.ComplianceResultsFor(f.ctx, f.agent, p.ID)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]string{}
		for _, r := range rows {
			got[r.CheckID] = r.State
		}
		return got
	}
	if got := run(`{"ok":true,"results":[{"id":"1","state":"pass"},{"id":"2","state":"fail"}]}`); len(got) != 2 {
		t.Fatalf("stored %v", got)
	}
	if got := run(`{"ok":true,"results":[{"id":"1","state":"unknown"}]}`); got["1"] != "pass" || got["2"] != "fail" {
		t.Errorf("after an unfinished run: %v", got)
	}
	if got := run(`{"ok":true,"results":[{"id":"1","state":"pass"},{"id":"2","state":"pass"}]}`); got["2"] != "pass" {
		t.Errorf("after a finished run: %v", got)
	}
}
