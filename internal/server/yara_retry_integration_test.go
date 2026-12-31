package server

import (
	"encoding/json"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// A finding the database could not take has the report delivered again: the
// others are recorded at once, and nothing is counted twice.
func TestYaraFindingsSurviveADatabaseError(t *testing.T) {
	f := newMCPFixture(t)
	rule := f.yaraRule()
	id := idgen.New("yscan-")
	if err := f.st.CreateYaraScan(f.ctx, store.YaraScan{ID: id, AgentID: f.agent, RuleIDs: []string{rule.ID}, Origin: "manual", Status: "dispatched", Memory: true}); err != nil {
		t.Fatal(err)
	}
	mdmTestExec(t, `CREATE OR REPLACE FUNCTION test_refuse_finding() RETURNS trigger LANGUAGE plpgsql AS
$$ BEGIN RAISE EXCEPTION 'no space left' USING ERRCODE = '53100'; END $$`)
	mdmTestExec(t, `CREATE TRIGGER test_refuse_finding BEFORE INSERT ON rule_findings FOR EACH ROW
WHEN (NEW.matched_value LIKE '%unlucky%') EXECUTE FUNCTION test_refuse_finding()`)
	drop := func() { mdmTestExec(t, `DROP TRIGGER IF EXISTS test_refuse_finding ON rule_findings`) }
	t.Cleanup(drop)
	data, _ := json.Marshal(proto.YaraScanReport{ScanID: id, AgentID: f.agent, Memory: true,
		Matches:        []proto.YaraFileMatch{{RuleID: rule.ID, Path: "/tmp/unlucky", SHA256: "aa"}, {RuleID: rule.ID, Path: "/tmp/fine", SHA256: "bb"}},
		ProcessMatches: []proto.YaraProcessMatch{{RuleID: rule.ID, PID: 7, Name: "unlucky"}}})
	record := func() error { return f.s.recordYaraReport(f.ctx, proto.SensorSnapshot{AgentID: f.agent, Data: data}) }
	count := func(want int) {
		t.Helper()
		found, err := f.st.ListRuleFindings(f.ctx, rule.ID, 10)
		if err != nil || len(found) != want {
			t.Fatalf("%d findings, want %d: %+v %v", len(found), want, found, err)
		}
		for _, x := range found {
			if x.Count != 1 {
				t.Errorf("%s was counted %d times", x.MatchedValue, x.Count)
			}
		}
	}
	err := record()
	if err == nil {
		t.Error("the report was taken although findings are missing")
	} else if refusedForContent(err) {
		t.Errorf("a full disk is not the report's fault: %v", err)
	}
	count(1)
	drop()
	if err := record(); err != nil {
		t.Fatal(err)
	}
	count(3)
}
