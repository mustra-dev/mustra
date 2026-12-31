package server

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A message the broker delivers again, after a lost acknowledgement or a
// failed write, raises no finding's count a second time.
func TestRedeliveredEventsCountOnce(t *testing.T) {
	f := newMCPFixture(t)
	user := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	marker := strings.ReplaceAll(idgen.New("m"), "-", "")
	body, _ := json.Marshal(map[string]any{"text": "title: once " + marker + "\nlogsource:\n  category: file_event\ndetection:\n  sel:\n    TargetFilename|contains: " + marker + "\n  condition: sel\n"})
	w := f.route(user, "POST /api/hunt/rules/import", "", string(body))
	var imported importRulesResponse
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &imported) != nil || len(imported.Created) != 1 {
		t.Fatalf("import: %d %s", w.Code, w.Body)
	}
	rule := imported.Created[0].ID
	t.Cleanup(func() { _ = f.st.DeleteDetectionRule(f.ctx, rule) })
	signal := idgen.New("sig-")
	if err := f.st.UpsertSignal(f.ctx, store.Signal{ID: signal, Name: marker, Severity: "warning", Enabled: true,
		Expression: `file.path contains "` + marker + `"`, Objects: []string{"file"}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.st.DeleteSignal(f.ctx, signal) })
	ioc := idgen.New("ioc-")
	if _, err := f.st.UpsertIOC(f.ctx, store.IOC{ID: ioc, Name: marker, Kind: store.IOCFilePath, Value: marker, Severity: "warning", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteIOC(f.ctx, ioc) })
	f.s.loadSignals(f.ctx, true)
	f.s.loadDetectionRules(f.ctx, true)

	batch := func(paths ...string) proto.FileEventBatch {
		b := proto.FileEventBatch{AgentID: f.agent, Until: time.Now()}
		for _, p := range paths {
			b.Events = append(b.Events, proto.FileEvent{Path: p, Op: "write", At: time.Now().UTC()})
		}
		return b
	}
	check := func(when string, events, count int) {
		t.Helper()
		rules, err := f.st.ListRuleFindings(f.ctx, rule, 10)
		if err != nil {
			t.Fatal(err)
		}
		var ruleCount int
		for _, r := range rules {
			ruleCount += int(r.Count)
		}
		r, err := f.st.GetDetectionRule(f.ctx, rule)
		if err != nil || r == nil {
			t.Fatal(err)
		}
		signals, err := f.st.ListSignalFindings(f.ctx, 1000)
		if err != nil {
			t.Fatal(err)
		}
		signalCount := 0
		for _, s := range signals {
			if s.SignalID == signal {
				signalCount = int(s.Count)
			}
		}
		rows, err := f.st.ListFileEvents(f.ctx, f.agent, false, 100)
		if err != nil {
			t.Fatal(err)
		}
		if ruleCount != count || int(r.HitCount) != count || signalCount != count || len(rows) != events {
			t.Fatalf("%s: rule finding %d, rule hits %d, signal %d, want %d; %d events, want %d", when, ruleCount, r.HitCount, signalCount, count, len(rows), events)
		}
	}
	paths := []string{"/tmp/" + marker + "/a", "/tmp/" + marker + "/b"}
	bad := batch(paths...)
	bad.Events[1].Path += "-refused"
	c, err := pgx.Connect(f.ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(f.ctx)
	const refusal = "test_refusal"
	if _, err := c.Exec(f.ctx, `ALTER TABLE file_events ADD CONSTRAINT `+refusal+` CHECK (path NOT LIKE '%-refused') NOT VALID`); err != nil {
		t.Fatal(err)
	}
	defer c.Exec(f.ctx, `ALTER TABLE file_events DROP CONSTRAINT IF EXISTS `+refusal)
	if err := f.s.handleFileEvents(f.ctx, "1@1", bad); err == nil {
		t.Fatal("a batch that cannot be stored was accepted")
	}
	check("after a failed write", 0, 0)
	for range 2 {
		if err := f.s.handleFileEvents(f.ctx, "1@1", batch(paths...)); err != nil {
			t.Fatal(err)
		}
		check("after the message, twice", 2, 2)
	}
	found, err := f.st.ListIOCFindings(f.ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, i := range found {
		if i.IOCID == ioc {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d indicator findings, want one for each path", n)
	}
	if err := f.s.handleFileEvents(f.ctx, "2@1", batch(paths[0])); err != nil {
		t.Fatal(err)
	}
	check("after another message", 3, 3)

	// Rules are read every half minute: one that is gone does not hold up
	// the events it matched.
	if _, err := f.st.DeleteSignal(f.ctx, signal); err != nil {
		t.Fatal(err)
	}
	if err := f.s.handleFileEvents(f.ctx, "3@1", batch(paths[0])); err != nil {
		t.Fatalf("a deleted signal refused the events: %v", err)
	}

	// Only what the broker cannot deliver any more is forgotten.
	if _, err := f.st.PruneEventMessages(f.ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	res, err := f.st.RecordEventBatch(f.ctx, store.EventBatch{AgentID: f.agent, MessageID: "3@1", Files: []store.FileEvent{{AgentID: f.agent, Op: "write"}}})
	if err != nil || !res.Duplicate {
		t.Fatalf("a recent message was forgotten: %+v %v", res, err)
	}
}

// The report of a scan says the same thing each time it is delivered.
func TestRedeliveredScanCountsOnce(t *testing.T) {
	f := newMCPFixture(t)
	rule := idgen.New("rule-")
	if _, _, err := f.st.SaveDetectionRule(f.ctx, store.DetectionRule{ID: rule, Kind: store.RuleKindYARA, Name: rule, Severity: "warning", Source: "rule a { condition: true }"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteDetectionRule(f.ctx, rule) })
	for i, scan := range []string{"s1", "s1", "s2"} {
		isNew, err := f.st.RecordRuleFinding(f.ctx, store.RuleFinding{ID: idgen.New("rule-f-"), RuleID: rule, AgentID: f.agent, MatchedValue: "/x#1",
			Detail: map[string]any{"scan_id": scan}})
		if err != nil || isNew != (i == 0) {
			t.Fatalf("report %d: new=%v %v", i, isNew, err)
		}
	}
	list, err := f.st.ListRuleFindings(f.ctx, rule, 10)
	if err != nil || len(list) != 1 || list[0].Count != 2 {
		t.Fatalf("want one finding seen by two scans: %+v %v", list, err)
	}
}
