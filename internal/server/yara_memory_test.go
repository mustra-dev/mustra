package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestYaraMemoryRequestBounds(t *testing.T) {
	many := make([]string, yaraMemoryMaxEndpoints+1)
	for i := range many {
		many[i] = strings.Repeat("a", i+1)
	}
	ok := yaraMemoryScanRequest{AgentIDs: []string{" a ", "a", ""}, Processes: []string{"nginx*", "svchost.exe"}, Reason: " r "}
	if err := ok.check(); err != nil || len(ok.AgentIDs) != 1 || ok.Reason != "r" {
		t.Errorf("%+v %v", ok, err)
	}
	for name, req := range map[string]yaraMemoryScanRequest{
		"no endpoint":  {AgentIDs: []string{" "}, Reason: "r"},
		"too many":     {AgentIDs: many, Reason: "r"},
		"a path":       {AgentIDs: []string{"a"}, Reason: "r", Processes: []string{"/usr/bin/x"}},
		"bad pattern":  {AgentIDs: []string{"a"}, Reason: "r", Processes: []string{"[a"}},
		"long running": {AgentIDs: []string{"a"}, Reason: "r", TimeBudgetSeconds: 100000},
	} {
		var he httpError
		if err := req.check(); !errors.As(err, &he) || he.code != http.StatusBadRequest {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, c := range []struct {
		os    string
		level int
		want  string
	}{{"linux", 3, ""}, {"windows", 3, ""}, {"linux", 2, "needs agent 1.11.0"}, {"darwin", 3, "not supported on macOS"}, {"", 3, "not known yet"}} {
		err := checkYaraMemoryAgent(c.os, c.level)
		if (err == nil) != (c.want == "") || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s level %d: %v", c.os, c.level, err)
		}
	}
}

// Reading memory needs the right to collect evidence and the right to run a
// rule, a reason, and endpoints named one by one; what comes back becomes a
// finding that says where and never what.
func TestYaraMemoryScan(t *testing.T) {
	f := newMCPFixture(t)
	var sent []proto.AgentCommand
	agents := &yaraAgents{quarantineAgent: quarantineAgent{reply: func(c proto.AgentCommand) (proto.AgentCommandResult, error) {
		sent = append(sent, c)
		return proto.AgentCommandResult{OK: true, Output: "started"}, nil
	}}}
	f.s.agentRequest = agents.request
	rule := f.yaraRule()
	current, mac := f.online("memory"), f.online("mac")
	for id, facts := range map[string]proto.Facts{
		current: {OS: "linux", Settings: &proto.AgentSettings{YaraLevel: 3}},
		mac:     {OS: "darwin", Settings: &proto.AgentSettings{YaraLevel: 3}},
	} {
		facts.AgentID, facts.Hostname = id, id
		if err := f.st.RecordFacts(f.ctx, facts); err != nil {
			t.Fatal(err)
		}
	}
	const pattern = "POST /api/hunt/rules/scan-memory"
	body := func(more string, ids ...string) string {
		raw, _ := json.Marshal(ids)
		return `{"agent_ids":` + string(raw) + `,"rule_ids":["` + rule.ID + `"]` + more + `}`
	}
	// The whole route, with its permission checks and gate.
	call := func(u *store.User, body string) *httptest.ResponseRecorder { return f.route(u, pattern, "", body) }
	reason := `,"reason":"INC-1"`
	for name, u := range map[string]*store.User{
		"evidence only": f.user(auth.PermFleetRead, auth.PermThreatsCollect),
		"rules only":    f.user(auth.PermFleetRead, auth.PermSettingsManage),
	} {
		if w := call(u, body(reason, current)); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	both := f.user(auth.PermFleetRead, auth.PermThreatsCollect, auth.PermSettingsManage)
	for name, b := range map[string]string{"no reason": body("", current), "nobody named": body(reason)} {
		if w := call(both, b); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
	if len(sent) != 0 {
		t.Fatalf("refused requests reached endpoints: %+v", sent)
	}

	w := call(both, body(reason+`,"processes":["nginx"]`, current, mac, f.agent))
	var out yaraScanResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil || out.Dispatched != 1 || out.Failed != 2 {
		t.Fatalf("scan: %d %s", w.Code, w.Body)
	}
	if len(sent) != 1 || sent[0].Yara == nil || sent[0].Yara.Memory == nil || len(sent[0].Yara.Paths) != 0 || sent[0].Yara.Memory.Processes[0] != "nginx" {
		t.Fatalf("sent: %+v", sent)
	}
	var scanID string
	for _, sc := range out.Scans {
		want := map[string]string{current: "", mac: "macOS", f.agent: "needs agent 1.11.0"}[sc.AgentID]
		if !sc.Memory || (want == "") != (sc.Error == "") || !strings.Contains(sc.Error, want) {
			t.Errorf("%+v, want %q", sc, want)
		}
		if sc.AgentID == current {
			scanID = sc.ID
		}
	}

	rep := proto.YaraScanReport{ScanID: scanID, AgentID: current, Memory: true, ProcessesScanned: 2, ProcessesPartial: 1,
		ProcessesSkipped: map[string]int{"protected": 3}, NotEvaluated: []proto.YaraNotEvaluated{{RuleID: rule.ID, Rule: rule.Name, Reason: "too long", Count: 1, Example: "x (pid 1)"}},
		ProcessMatches: []proto.YaraProcessMatch{
			{RuleID: rule.ID, Rule: rule.Name, PID: 42, Name: "nginx", Exe: "/usr/sbin/nginx", StartedAt: "2027-01-01T00:00:00Z",
				Strings: []proto.YaraMemoryHit{{ID: "$a", Address: "0x7f00", Length: 1, Region: "0x7000-0x8000", Perms: "rw-p"}}},
			{RuleID: idgen.New("drule-"), Rule: "not asked for", PID: 1, Name: "x"}}}
	data, _ := json.Marshal(rep)
	if err := f.s.recordYaraReport(f.ctx, proto.SensorSnapshot{AgentID: current, Data: data}); err != nil {
		t.Fatal(err)
	}
	sc, err := f.st.GetYaraScan(f.ctx, scanID)
	if err != nil || sc == nil || sc.Status != "finished" || sc.ProcessesScanned != 2 || sc.ProcessesPartial != 1 || sc.ProcessesSkipped["protected"] != 3 ||
		len(sc.NotEvaluated) != 1 || sc.NotEvaluated[0].Reason != "too long" || len(sc.Processes) != 1 {
		t.Errorf("stored scan: %+v %v", sc, err)
	}
	found, err := f.st.ListRuleFindings(f.ctx, rule.ID, 10)
	if err != nil || len(found) != 1 || found[0].MatchedValue != "process /usr/sbin/nginx#42@2027-01-01T00:00:00Z" || found[0].Detail["memory"] == nil {
		t.Errorf("findings: %+v %v", found, err)
	}
}
