package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func countingRule(title, marker string) string {
	return "title: " + title + "\nlogsource:\n  category: process_creation\ndetection:\n  s:\n    CommandLine|contains: " + marker +
		"\n  timeframe: 5m\n  condition: s | count() by User > 2\nlevel: high\n"
}

// A rule about a number of events becomes one finding when the number is
// reached, counts an event that is delivered twice once, and goes on where
// it was after a restart.
func TestSigmaCountsAcrossRestart(t *testing.T) {
	f := newMCPFixture(t)
	user := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	marker := strings.ReplaceAll(idgen.New("m"), "-", "")
	title := "count " + marker
	body, _ := json.Marshal(map[string]any{"text": countingRule(title, marker)})

	w := f.route(user, "POST /api/hunt/rules/validate", "", string(body))
	var checked validateRulesResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &checked) != nil || len(checked.Rules) != 1 ||
		checked.Rules[0].Counts != "at least 3 events within 5m on one endpoint with the same User" {
		t.Fatalf("validate: %d %s", w.Code, w.Body)
	}
	w = f.route(user, "POST /api/hunt/rules/import", "", string(body))
	var imported importRulesResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &imported) != nil || len(imported.Created) != 1 {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	rule := imported.Created[0]
	t.Cleanup(func() { _ = f.st.DeleteDetectionRule(f.ctx, rule.ID) })

	start := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	event := func(s *Server, n int) string {
		ev := proto.ProcessEvent{PID: int32(n), Name: "sh", Username: "root", Cmdline: fmt.Sprint(marker, n), At: start.Add(time.Duration(n) * time.Second)}
		var found eventHits
		hit := s.matchSigmaRules(f.ctx, &found, f.agent, processSigmaEvent(ev), "sh "+ev.Cmdline, 1, ev.At)
		if _, err := s.recordEvents(f.ctx, store.EventBatch{AgentID: f.agent, Processes: []store.ProcessEvent{{AgentID: f.agent, PID: ev.PID, Name: ev.Name, At: ev.At}}}, found); err != nil {
			t.Fatal(err)
		}
		return hit
	}
	findings := func() []store.RuleFinding {
		t.Helper()
		list, err := f.st.ListRuleFindings(f.ctx, rule.ID, 10)
		if err != nil {
			t.Fatal(err)
		}
		return list
	}
	for _, n := range []int{1, 2, 1, 2} {
		if event(f.s, n) != "" {
			t.Fatal("two events were enough for a rule that asks for three")
		}
	}
	f.s.saveSigmaCounts(f.ctx)

	restarted := &Server{store: f.st, logger: f.s.logger, auth: f.s.auth}
	restarted.loadDetectionRules(f.ctx, true)
	if event(restarted, 2) != "" || len(findings()) != 0 {
		t.Fatal("an event delivered again after the restart was counted again")
	}
	if event(restarted, 3) != rule.ID {
		t.Fatal("the third event did not complete the count")
	}
	got := findings()
	if len(got) != 1 || got[0].Count != 1 || got[0].Detail["counted"] != float64(3) || !strings.HasPrefix(got[0].Context, "3 events in 2s with User root; last: sh ") {
		t.Fatalf("findings: %+v", got)
	}
	for n := range 3 {
		event(restarted, n+1)
	}
	if got := findings(); got[0].Count != 1 {
		t.Errorf("events delivered again after the finding were counted: %+v", got)
	}
	if err := f.st.DeleteDetectionRule(f.ctx, rule.ID); err != nil {
		t.Fatal(err)
	}
	restarted.saveSigmaCounts(f.ctx) // the rule is gone, and its count with it
	if left, err := f.st.SigmaCounts(f.ctx); err != nil || left[rule.ID] != nil {
		t.Errorf("a deleted rule left its count: %v", err)
	}
}

// Trying a rule out counts over the stored events in the order they
// happened, and says when one event alone would only be counted.
func TestSigmaCountTest(t *testing.T) {
	f := newMCPFixture(t)
	user := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	marker := strings.ReplaceAll(idgen.New("m"), "-", "")
	start := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	var rows []store.ProcessEvent
	for n := range 7 {
		rows = append(rows, store.ProcessEvent{AgentID: f.agent, Kind: "start", PID: int32(n), Name: "sh", Username: "root", Count: 1,
			Cmdline: fmt.Sprint(marker, n), At: start.Add(time.Duration(n) * time.Second)})
	}
	if err := f.st.InsertProcessEvents(f.ctx, rows); err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(map[string]any{"text": countingRule("t", marker), "recent": true, "event": map[string]string{"CommandLine": marker}})
	w := f.route(user, "POST /api/hunt/rules/test", "", string(body))
	var out testRulesResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &out) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(out.SigmaEventMatches) != 0 || len(out.SigmaEventCounted) != 1 {
		t.Errorf("one event: %+v", out)
	}
	if len(out.Hits) != 2 || !out.Hits[0].At.Equal(start.Add(5*time.Second)) || !out.Hits[1].At.Equal(start.Add(2*time.Second)) ||
		!strings.HasPrefix(out.Hits[0].Summary, "3 events in 2s") {
		t.Errorf("hits: %+v", out.Hits)
	}
}

// A temporal correlation becomes a finding that says when each rule matched.
func TestSigmaTemporalFinding(t *testing.T) {
	f := newMCPFixture(t)
	user := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	marker := strings.ReplaceAll(idgen.New("m"), "-", "")
	part := func(name string) string {
		return "title: " + name + " " + marker + "\nname: " + name + "\nlogsource: {category: process_creation}\ndetection: {s: {CommandLine|contains: " + marker + name + "}, condition: s}\n---\n"
	}
	text := part("first") + part("second") + "title: both " + marker +
		"\ncorrelation: {type: temporal_ordered, rules: [first, second], group-by: [User], timespan: 5m}\nlevel: high\n"
	body, _ := json.Marshal(map[string]any{"text": text})
	w := f.route(user, "POST /api/hunt/rules/import", "", string(body))
	var imported importRulesResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &imported) != nil || len(imported.Created) != 1 {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	rule := imported.Created[0]
	t.Cleanup(func() { _ = f.st.DeleteDetectionRule(f.ctx, rule.ID) })
	start := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	for i, name := range []string{"second", "first", "second"} {
		ev := proto.ProcessEvent{PID: int32(i), Name: "sh", Username: "root", Cmdline: marker + name, At: start.Add(time.Duration(i) * time.Minute)}
		var found eventHits
		hit := f.s.matchSigmaRules(f.ctx, &found, f.agent, processSigmaEvent(ev), "sh "+ev.Cmdline, 1, ev.At)
		if (hit == rule.ID) != (i == 2) {
			t.Fatalf("event %d: %q", i, hit)
		}
		if _, err := f.s.recordEvents(f.ctx, store.EventBatch{AgentID: f.agent, Processes: []store.ProcessEvent{{AgentID: f.agent, PID: ev.PID, Name: ev.Name, At: ev.At}}}, found); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.st.ListRuleFindings(f.ctx, rule.ID, 10)
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	want := "first " + marker + ", then second " + marker + " in 1m0s with User root; last: sh "
	if rules, _ := got[0].Detail["rules"].([]any); !strings.HasPrefix(got[0].Context, want) || len(rules) != 2 ||
		rules[0].(map[string]any)["at"] != start.Add(time.Minute).Format(time.RFC3339) {
		t.Errorf("%+v", got[0])
	}
}

// A rule that counts over the whole fleet adds up what two endpoints saw,
// and its finding names both.
func TestSigmaFleetFinding(t *testing.T) {
	f := newMCPFixture(t)
	user := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	marker := strings.ReplaceAll(idgen.New("m"), "-", "")
	body, _ := json.Marshal(map[string]any{"text": "mustra_fleet: true\n" + countingRule("fleet "+marker, marker)})
	w := f.route(user, "POST /api/hunt/rules/import", "", string(body))
	var imported importRulesResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &imported) != nil || len(imported.Created) != 1 {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	rule := imported.Created[0]
	t.Cleanup(func() { _ = f.st.DeleteDetectionRule(f.ctx, rule.ID) })
	at := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	ev := proto.ProcessEvent{PID: 7, Name: "sh", Username: "root", Cmdline: marker, At: at}
	for i, agent := range []string{"other-" + marker, f.agent, f.agent} {
		ev.At = at.Add(time.Duration(i/2) * time.Second)
		var found eventHits
		hit := f.s.matchSigmaRules(f.ctx, &found, agent, processSigmaEvent(ev), "sh "+ev.Cmdline, 1, ev.At)
		if (hit == rule.ID) != (i == 2) {
			t.Fatalf("event %d: %q", i, hit)
		}
		if hit == "" {
			continue
		}
		if _, err := f.s.recordEvents(f.ctx, store.EventBatch{AgentID: agent, Processes: []store.ProcessEvent{{AgentID: agent, PID: ev.PID, Name: ev.Name, At: ev.At}}}, found); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.st.ListRuleFindings(f.ctx, rule.ID, 10)
	if err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	list, _ := got[0].Detail["endpoints"].([]any)
	if got[0].AgentID != f.agent || got[0].Detail["endpoint_count"] != float64(2) || len(list) != 2 {
		t.Errorf("%+v", got[0])
	}
}

// A correlation of a count becomes a finding, and goes on where it was when
// the server restarts between the two.
func TestSigmaNestedFinding(t *testing.T) {
	f := newMCPFixture(t)
	user := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	marker := strings.ReplaceAll(idgen.New("m"), "-", "")
	part := func(name string) string {
		return "title: " + name + " " + marker + "\nname: " + name + "\nlogsource: {category: process_creation}\ndetection: {s: {CommandLine|contains: " + marker + name + "}, condition: s}\n---\n"
	}
	text := part("fail") + part("good") + "title: many " + marker + "\nname: many\ncorrelation: {type: event_count, rules: [fail], group-by: [User], timespan: 5m, condition: {gte: 3}}\n---\n" +
		"title: then " + marker + "\ncorrelation: {type: temporal_ordered, rules: [many, good], group-by: [User], timespan: 5m}\nlevel: high\n"
	body, _ := json.Marshal(map[string]any{"text": text})
	w := f.route(user, "POST /api/hunt/rules/import", "", string(body))
	var imported importRulesResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &imported) != nil || len(imported.Created) != 1 {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	rule := imported.Created[0]
	t.Cleanup(func() { _ = f.st.DeleteDetectionRule(f.ctx, rule.ID) })
	start := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	for i, name := range []string{"good", "fail", "fail", "fail", "good"} {
		if i == 4 {
			f.s.saveSigmaCounts(f.ctx)
			f.s = &Server{store: f.st, logger: f.s.logger, auth: f.s.auth}
		}
		ev := proto.ProcessEvent{PID: int32(i), Name: "sh", Username: "root", Cmdline: marker + name, At: start.Add(time.Duration(i) * time.Second)}
		var found eventHits
		hit := f.s.matchSigmaRules(f.ctx, &found, f.agent, processSigmaEvent(ev), "sh "+ev.Cmdline, 1, ev.At)
		if (hit == rule.ID) != (i == 4) {
			t.Fatalf("event %d: %q", i, hit)
		}
		if _, err := f.s.recordEvents(f.ctx, store.EventBatch{AgentID: f.agent, Processes: []store.ProcessEvent{{AgentID: f.agent, PID: ev.PID, Name: ev.Name, At: ev.At}}}, found); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.st.ListRuleFindings(f.ctx, rule.ID, 10)
	if err != nil || len(got) != 1 || !strings.HasPrefix(got[0].Context, "many "+marker+", then good "+marker+" in 1s with User root; last: sh ") {
		t.Fatalf("%+v %v", got, err)
	}
}
