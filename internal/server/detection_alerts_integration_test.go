package server

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// An event that several indicators describe is a finding of each: the one
// that comes first may be the harmless one.
func TestEveryMatchingIndicatorHasItsFinding(t *testing.T) {
	f := newMCPFixture(t)
	word := strings.ReplaceAll(idgen.New("w"), "-", "")
	add := func(kind, value string) string {
		i := store.IOC{ID: idgen.New("ioc-"), Name: idgen.New("name-"), Kind: kind, Value: value, Severity: "warning", Enabled: true}
		if _, err := f.st.UpsertIOC(f.ctx, i); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteIOC(context.Background(), i.ID) })
		return i.ID
	}
	want := []string{
		add(store.IOCFilePath, word), add(store.IOCFilePath, "/etc/cron.d/"+word),
		add(store.IOCProcessName, word), add(store.IOCProcessName, strings.ToUpper(word)+" "),
	}
	now := time.Now().UTC()
	if err := f.s.handleFileEvents(f.ctx, idgen.New("m-"), proto.FileEventBatch{AgentID: f.agent, Until: now,
		Events: []proto.FileEvent{{Path: "/etc/cron.d/" + word, Op: "create", At: now}}}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.handleProcessEvents(f.ctx, idgen.New("m-"), proto.ProcessEventBatch{AgentID: f.agent, Until: now,
		Events: []proto.ProcessEvent{{Name: word, At: now}}}); err != nil {
		t.Fatal(err)
	}
	all, err := f.st.ListIOCFindings(f.ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for i, id := range want {
		if !slices.ContainsFunc(all, func(x store.IOCFinding) bool { return x.IOCID == id && x.AgentID == f.agent }) {
			t.Errorf("indicator %d matched and has no finding", i)
		}
	}
}

// alertsAbout counts the notifications whose title or body has word in it.
func alertsAbout(t *testing.T, st *store.Store, word string) int {
	t.Helper()
	list, _, err := st.ListNotifications(context.Background(), "nobody", 200)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, a := range list {
		if strings.Contains(a.Title+a.Body, word) {
			n++
		}
	}
	return n
}

// Acknowledging says "seen" about what happened, not about the next time: a
// finding that is opened again is told about again, once.
func TestAReopenedFindingIsToldAbout(t *testing.T) {
	f := newMCPFixture(t)
	word := strings.ReplaceAll(idgen.New("w"), "-", "")
	rule := store.DetectionRule{ID: idgen.New("rule-"), Kind: store.RuleKindSigma, Name: "rule " + word, Severity: "warning", Enabled: true, Logsource: "file_event",
		Source: "title: " + word + "\nlogsource:\n  category: file_event\ndetection:\n  sel:\n    TargetFilename|contains: " + word + "\n  condition: sel\n"}
	if _, _, err := f.st.SaveDetectionRule(f.ctx, rule); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteDetectionRule(context.Background(), rule.ID) })
	signal := idgen.New("sig-")
	if err := f.st.UpsertSignal(f.ctx, store.Signal{ID: signal, Name: "signal " + word, Severity: "warning", Enabled: true,
		Expression: `file.path contains "` + word + `"`, Objects: []string{"file"}}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.st.DeleteSignal(context.Background(), signal) })
	f.s.loadSignals(f.ctx, true)
	f.s.loadDetectionRules(f.ctx, true)
	fire := func(when string, want int) {
		t.Helper()
		now := time.Now().UTC()
		if err := f.s.handleFileEvents(f.ctx, idgen.New("m-"), proto.FileEventBatch{AgentID: f.agent, Until: now,
			Events: []proto.FileEvent{{Path: "/etc/x", Op: "write", At: now}, {Path: "/etc/" + word, Op: "write", At: now}}}); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"rule " + word, "signal " + word} {
			if n := alertsAbout(t, f.st, name); n != want {
				t.Errorf("%s: %d alerts about the %s, want %d", when, n, strings.Fields(name)[0], want)
			}
		}
	}
	fire("first", 1)
	fire("again while open", 1)
	rules, err := f.st.ListRuleFindings(f.ctx, rule.ID, 10)
	if err != nil || len(rules) != 1 {
		t.Fatalf("%+v %v", rules, err)
	}
	signals, err := f.st.ListSignalFindings(f.ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.AcknowledgeRuleFinding(f.ctx, rules[0].ID, true); err != nil {
		t.Fatal(err)
	}
	for _, s := range signals {
		if s.SignalID == signal {
			if _, err := f.st.AcknowledgeSignalFinding(f.ctx, s.ID, true); err != nil {
				t.Fatal(err)
			}
		}
	}
	fire("after it was acknowledged", 2)
	fire("again after that", 2)
}

// An indicator's finding opens again when the thing happens again or comes
// back, and not because it is still there or somebody removed it.
func TestAnAcknowledgedIndicatorOpensAgain(t *testing.T) {
	f := newMCPFixture(t)
	word := strings.ReplaceAll(idgen.New("w"), "-", "")
	ids := map[string]string{}
	for kind, value := range map[string]string{store.IOCFilePath: "/etc/cron.d/" + word, store.IOCProcessName: word} {
		i := store.IOC{ID: idgen.New("ioc-"), Name: kind + " " + word, Kind: kind, Value: value, Severity: "warning", Enabled: true}
		if _, err := f.st.UpsertIOC(f.ctx, i); err != nil {
			t.Fatal(err)
		}
		ids[kind] = i.ID
		t.Cleanup(func() { _ = f.st.DeleteIOC(context.Background(), i.ID) })
	}
	finding := func(kind string) store.IOCFinding {
		t.Helper()
		all, err := f.st.ListIOCFindings(f.ctx, 1000)
		if err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(all, func(x store.IOCFinding) bool { return x.IOCID == ids[kind] })
		if i < 0 {
			t.Fatalf("no finding of the %s", kind)
		}
		return all[i]
	}
	file := func(ops ...string) {
		t.Helper()
		now := time.Now().UTC()
		var evs []proto.FileEvent
		for _, op := range ops {
			evs = append(evs, proto.FileEvent{Path: "/etc/cron.d/" + word, Op: op, At: now})
		}
		if err := f.s.handleFileEvents(f.ctx, idgen.New("m-"), proto.FileEventBatch{AgentID: f.agent, Until: now, Events: evs}); err != nil {
			t.Fatal(err)
		}
	}
	process := func() {
		t.Helper()
		now := time.Now().UTC()
		if err := f.s.handleProcessEvents(f.ctx, idgen.New("m-"), proto.ProcessEventBatch{AgentID: f.agent, Until: now,
			Events: []proto.ProcessEvent{{Name: word, At: now}}}); err != nil {
			t.Fatal(err)
		}
	}
	hunted := func(watched bool) {
		t.Helper()
		if _, err := f.st.RecordIOCFinding(f.ctx, store.IOCFinding{ID: idgen.New("ioc-f-"), IOCID: ids[store.IOCProcessName], AgentID: f.agent,
			MatchedValue: word, Context: "running", Watched: watched}); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when, kind string, acknowledged bool, alerts int) {
		t.Helper()
		if got := finding(kind).Acknowledged; got != acknowledged {
			t.Errorf("%s: acknowledged is %v", when, got)
		}
		if n := alertsAbout(t, f.st, kind+" "+word); n != alerts {
			t.Errorf("%s: %d alerts, want %d", when, n, alerts)
		}
	}
	acknowledge := func(kind string) {
		t.Helper()
		if _, err := f.st.AcknowledgeIOCFinding(f.ctx, finding(kind).ID, true); err != nil {
			t.Fatal(err)
		}
	}

	file("create")
	file("write")
	check("while open", store.IOCFilePath, false, 1)
	acknowledge(store.IOCFilePath)
	file("remove")
	file("chmod", "rename")
	check("removed", store.IOCFilePath, true, 1)
	file("create", "chmod")
	check("created again", store.IOCFilePath, false, 2)

	process()
	check("started", store.IOCProcessName, false, 1)
	acknowledge(store.IOCProcessName)
	hunted(true)
	check("still running", store.IOCProcessName, true, 1)
	mdmTestExec(t, `UPDATE ioc_findings SET last_seen = now() - interval '3 days' WHERE ioc_id = $1`, ids[store.IOCProcessName])
	hunted(false)
	check("after the server was off", store.IOCProcessName, true, 1)
	mdmTestExec(t, `UPDATE ioc_findings SET last_seen = now() - interval '3 days' WHERE ioc_id = $1`, ids[store.IOCProcessName])
	hunted(true)
	check("back after days", store.IOCProcessName, false, 1) // the hunt announces its own
	acknowledge(store.IOCProcessName)
	process()
	check("started again", store.IOCProcessName, false, 2)
}
