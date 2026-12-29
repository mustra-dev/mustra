package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func sprayRule(title, marker string) string {
	return "title: " + title + "\nlogsource:\n  product: windows\n  service: security\ndetection:\n  s:\n    EventID: 4625\n    TargetUserName: " + marker +
		"\n  timeframe: 10m\n  condition: s | count(Computer) by IpAddress > 1\nlevel: high\n"
}

func TestLogRulesForSystems(t *testing.T) {
	audit := "title: a\nlogsource:\n  service: auditd\ndetection:\n  s: {type: EXECVE}\n  condition: s\n"
	list := []store.DetectionRule{
		{Name: "win", Kind: store.RuleKindSigma, Enabled: true, Source: sprayRule("win", "x")},
		{Name: "off", Kind: store.RuleKindSigma, Source: sprayRule("off", "x")},
		{Name: "lin", Kind: store.RuleKindSigma, Enabled: true, Source: audit},
		{Name: "proc", Kind: store.RuleKindSigma, Enabled: true, Source: countingRule("proc", "x")},
	}
	rules := logRulesFor(list)
	if len(rules["windows"]) != 1 || rules["windows"][0].Name != "win" || len(rules["linux"]) != 1 || rules["linux"][0].Name != "lin" {
		t.Fatalf("%+v", rules)
	}
	two := []proto.LogRule{{Name: "b", Source: "2"}, {Name: "a", Source: "1"}}
	a, err := logFollowConfig(two)
	b, _ := logFollowConfig([]proto.LogRule{two[1], two[0]})
	if err != nil || a.Revision == "" || a.Revision != b.Revision {
		t.Errorf("the order of the rules changes the revision: %q %q %v", a.Revision, b.Revision, err)
	}
	if none, err := logFollowConfig(nil); err != nil || none.Revision != "" || none.Rules != nil {
		t.Errorf("%+v %v", none, err)
	}
	var big []proto.LogRule
	for range 40000 {
		big = append(big, proto.LogRule{Name: idgen.New("r"), Source: idgen.New("s")})
	}
	if _, err := logFollowConfig(big); err == nil {
		t.Error("a set that does not fit in a message was packed")
	}
}

// A rule about an event log reaches the endpoints, and what they send of it
// is matched, counted over endpoints and kept.
func TestLogRuleEndToEnd(t *testing.T) {
	f := newMCPFixture(t)
	user := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	marker := strings.ReplaceAll(idgen.New("m"), "-", "")
	title := "spray " + marker
	facts := func(agent string, st *proto.LogFollowStatus) {
		t.Helper()
		if err := f.st.RecordFacts(f.ctx, proto.Facts{AgentID: agent, Hostname: agent, OS: "windows", Arch: "amd64", AgentVer: "1.14.0", Timestamp: time.Now(), LogFollow: st}); err != nil {
			t.Fatal(err)
		}
	}
	first, second := idgen.New("agt-"), idgen.New("agt-")
	for _, a := range []string{first, second} {
		if err := f.st.UpsertOnRegister(f.ctx, a, proto.AgentInfo{Hostname: a, OS: "windows"}); err != nil {
			t.Fatal(err)
		}
		if err := f.st.RecordHeartbeat(f.ctx, a, time.Now()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteAgent(f.ctx, a) })
	}
	facts(first, &proto.LogFollowStatus{})
	facts(second, nil)

	body, _ := json.Marshal(map[string]any{"text": sprayRule(title, marker)})
	w := f.route(user, "POST /api/hunt/rules/import", "", string(body))
	var imported importRulesResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &imported) != nil || len(imported.Created) != 1 {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	rule := imported.Created[0]
	t.Cleanup(func() { _ = f.st.DeleteDetectionRule(f.ctx, rule.ID) })
	if rule.Logsource != "windows/security" {
		t.Errorf("logsource %q", rule.Logsource)
	}

	var mu sync.Mutex
	sent := map[string]proto.AgentCommand{}
	f.s.agentRequest = func(_ context.Context, subject string, payload []byte) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		var cmd proto.AgentCommand
		if err := json.Unmarshal(payload, &cmd); err != nil {
			return nil, err
		}
		sent[subject] = cmd
		return []byte(`{"ok": true}`), nil
	}
	status := func() logRulesStatus {
		t.Helper()
		w := f.route(user, "GET /api/hunt/rules", "", "")
		var out listDetectionRulesResponse
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
			t.Fatalf("rules: %d %s", w.Code, w.Body)
		}
		return out.LogRules
	}
	before := status()
	if before.Rules == 0 || before.Pending == 0 || before.TooOld == 0 {
		t.Errorf("%+v", before)
	}
	f.s.pushLogRules(f.ctx)
	if c := sent[bnats.Cmd(first)]; c.Cmd != "follow_logs" || c.LogFollow == nil || c.LogFollow.Revision == "" {
		t.Errorf("sent %+v", c)
	}
	if _, ok := sent[bnats.Cmd(second)]; ok {
		t.Error("an agent too old for the rules was sent them")
	}
	configs, err := f.s.logFollowConfigs(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	facts(first, &proto.LogFollowStatus{Revision: configs["windows"].Revision, Problems: map[string]string{"Security": "no " + marker}})
	after := status()
	if after.Following != before.Following+1 || !slices.ContainsFunc(after.Problems, func(p logRuleProblem) bool { return p.Problem == "no "+marker && p.Endpoints == 1 }) {
		t.Errorf("%+v", after)
	}

	at := time.Now().Add(-time.Minute).UTC()
	clear(sent)
	f.s.pushLogRules(f.ctx)
	if _, ok := sent[bnats.Cmd(first)]; ok {
		t.Error("the same rules were sent again")
	}
	send := func(agent, ip string, secs int) {
		t.Helper()
		ev := proto.RecorderEvent{Kind: "log", Op: "Security", At: at.Add(time.Duration(secs) * time.Second), Count: 4, Summary: "Security 4625 " + marker,
			Fields: map[string]string{"EventID": "4625", "TargetUserName": marker, "IpAddress": ip, "Long": strings.Repeat("x", 10000)}}
		if err := f.s.handleRecorderEvents(f.ctx, idgen.New("msg"), proto.RecorderBatch{AgentID: agent, Events: []proto.RecorderEvent{ev}, Sources: map[string]string{"log": "winevent"}}); err != nil {
			t.Fatal(err)
		}
	}
	findings := func() []store.RuleFinding {
		t.Helper()
		list, err := f.st.ListRuleFindings(f.ctx, rule.ID, 10)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	send(first, "10.0.0.1", 0)
	send(first, "10.0.0.1", 1)
	send(second, "10.0.0.2", 2)
	if got := findings(); len(got) != 0 {
		t.Fatalf("one endpoint for each address was enough: %+v", got)
	}
	send(second, "10.0.0.1", 3)
	got := findings()
	if len(got) != 1 || got[0].AgentID != second || !strings.HasPrefix(got[0].Context, "2 endpoints in 2s with IpAddress 10.0.0.1") {
		t.Fatalf("%+v", got)
	}
	var detail struct {
		Endpoints []countedEndpoint
		Event     map[string]string
	}
	raw, _ := json.Marshal(got[0].Detail)
	if err := json.Unmarshal(raw, &detail); err != nil || !slices.Equal(detail.Endpoints, []countedEndpoint{{first, first}, {second, second}}) || len(detail.Event["Long"]) > maxFieldStored+100 {
		t.Errorf("%v %+v", err, detail.Endpoints)
	}
	events, err := f.st.ListRecorderEvents(f.ctx, "log", second, "", true, 10)
	if err != nil || len(events) != 1 || events[0].Op != "Security" || events[0].Fields["IpAddress"] != "10.0.0.1" {
		t.Errorf("%v %+v", err, events)
	}

	test, _ := json.Marshal(map[string]any{"text": sprayRule(title, marker), "event": map[string]string{"EventID": "4625", "TargetUserName": marker}, "recent": true})
	w = f.route(user, "POST /api/hunt/rules/test", "", string(test))
	var tested testRulesResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &tested) != nil || len(tested.SigmaEventCounted) != 1 || len(tested.Hits) != 1 {
		t.Errorf("test: %d %s", w.Code, w.Body)
	}
}

func TestLogRuleSaveCoversTheFleet(t *testing.T) {
	s := &Server{}
	body := sprayRule("t", "x")
	act, err := resolveRuleSave(s, nil, []byte(`{"text": `+string(mustJSON(t, body))+`}`))
	if err != nil || act.Fleet == nil {
		t.Errorf("saving a rule that reads the fleet's logs is not checked against the fleet: %+v %v", act, err)
	}
	if act, _ = resolveRuleSave(s, nil, []byte(`{"text": `+string(mustJSON(t, countingRule("p", "x")))+`}`)); act.Fleet != nil {
		t.Error("a rule on events the server has is checked against the fleet")
	}
}
