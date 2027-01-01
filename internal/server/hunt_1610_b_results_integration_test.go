package server

import (
	"encoding/json"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// sfc and wsl print UTF-16, which arrives with a NUL after every letter.
// Postgres refused the result, so a fix that failed was never counted and ran
// again at every pass, and one such check lost a whole compliance scan.
func TestResultsWithNULsAreStored(t *testing.T) {
	f := newMCPFixture(t)
	settings, _ := json.Marshal([]proto.EnforceSetting{{ID: "set-1", Name: "System files", Rules: []string{"p:x"}}})
	p := store.EnforcePolicy{ID: idgen.New("enf-"), Name: "NULs", Mode: "enforce", Enabled: true, Settings: settings, UpdatedBy: "t"}
	if err := f.st.UpsertEnforcePolicy(f.ctx, p); err != nil {
		t.Fatal(err)
	}
	const printed = "s\x00f\x00c\x00 failed"
	for range 2 {
		if _, err := f.st.RecordEnforceResult(f.ctx, store.EnforceResult{AgentID: f.agent, PolicyID: p.ID, SettingID: "set-1", Name: "System files",
			State: "failed", Detail: printed, Output: printed, Tasks: []proto.EnforceTask{{Name: printed, State: "failed"}}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.st.ListEnforceResults(f.ctx, p.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ConsecutiveFailures != 2 || got[0].Detail != "sfc failed" || got[0].Output != "sfc failed" || len(got[0].Tasks) != 1 || got[0].Tasks[0].Name != "sfc failed" {
		t.Errorf("enforce results: %+v", got)
	}

	pol := store.CompliancePolicy{ID: idgen.New("imported-"), Name: "NULs", OS: "windows", Source: "imported", Checks: json.RawMessage("[]"), CreatedBy: "t"}
	if err := f.st.UpsertCompliancePolicy(f.ctx, pol); err != nil {
		t.Fatal(err)
	}
	if err := f.st.ReplaceComplianceResults(f.ctx, f.agent, pol.ID, []store.ComplianceResult{
		{CheckID: "1", Title: "One", State: "pass"}, {CheckID: "2", Title: "Two", State: "fail", Detail: printed}}); err != nil {
		t.Fatal(err)
	}
	rows, err := f.st.ComplianceResultsFor(f.ctx, f.agent, pol.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].Detail != "sfc failed" {
		t.Errorf("compliance results: %+v", rows)
	}
}
