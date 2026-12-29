package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// revealFixture is a server with one endpoint, one rule and an agent that
// answers what the test tells it to.
type revealFixture struct {
	*mcpFixture
	agents *quarantineAgent
	rule   store.RevealRule
	do     func(u *store.User, pattern, body string) *httptest.ResponseRecorder
}

func newRevealFixture(t *testing.T) *revealFixture {
	f := &revealFixture{mcpFixture: newMCPFixture(t), agents: &quarantineAgent{reply: func(proto.AgentCommand) (proto.AgentCommandResult, error) {
		return proto.AgentCommandResult{OK: true, Output: "started"}, nil
	}}}
	f.s.agentRequest = f.agents.request
	handlers := map[string]http.Handler{}
	for _, e := range f.s.routeLog.entries {
		handlers[e.Pattern] = e.Handler
	}
	f.do = func(u *store.User, pattern, body string) *httptest.ResponseRecorder {
		t.Helper()
		method, path, _ := strings.Cut(pattern, " ")
		r := httptest.NewRequest(method, strings.ReplaceAll(path, "{id}", f.agent), strings.NewReader(body))
		r.SetPathValue("id", f.agent)
		w := httptest.NewRecorder()
		handlers[pattern].ServeHTTP(w, r.WithContext(auth.WithUser(r.Context(), u)))
		return w
	}
	f.rule = store.RevealRule{ID: idgen.New("rvl-"), Name: "cards", Kind: "rule", PatternIDs: []string{"credit_card", "email"},
		Roots: map[string][]string{"linux": {"/home"}}, MinMatches: 1, IntervalHours: 24, MaxSizeBytes: 1 << 20, CreatedBy: f.requester.Username}
	if err := f.st.UpsertRevealRule(f.ctx, f.rule); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteRevealRule(context.Background(), f.rule.ID) })
	return f
}

func (f *revealFixture) level(n int) {
	f.t.Helper()
	if err := f.st.RecordFacts(f.ctx, proto.Facts{AgentID: f.agent, Hostname: f.host, OS: "linux", Settings: &proto.AgentSettings{RevealLevel: n}}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *revealFixture) report(matches ...proto.RevealMatch) {
	f.t.Helper()
	now := time.Now().UTC().Format(time.RFC3339)
	if err := f.st.RecordRevealReport(f.ctx, proto.RevealReport{ScanID: idgen.New("scan-"), RuleID: f.rule.ID, AgentID: f.agent,
		Started: now, Finished: now, FilesSeen: 9, FilesScanned: 5, Skipped: 3, Unreadable: 2, Matches: matches}, time.Time{}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *revealFixture) findings() []store.RevealMatch {
	f.t.Helper()
	rows, err := f.st.ListRevealMatches(f.ctx, store.RevealMatchFilter{AgentID: f.agent})
	if err != nil {
		f.t.Fatal(err)
	}
	return rows
}

func (f *revealFixture) action(id string) store.RevealFileAction {
	f.t.Helper()
	w := f.do(f.requester, "GET /api/reveal/file-actions", "")
	var out revealFileActionsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		f.t.Fatal(w.Code, w.Body)
	}
	for _, a := range out.Actions {
		if a.ID == id {
			return a
		}
	}
	return store.RevealFileAction{}
}

const revealFilesRoute, revealLabelRoute = "POST /api/agents/{id}/reveal/files", "PUT /api/agents/{id}/reveal/label"

func TestRevealFileActions(t *testing.T) {
	f := newRevealFixture(t)
	f.level(1)
	sum, other := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	match := proto.RevealMatch{Path: "/home/x/cards.csv", PatternID: "credit_card", Count: 1, Confirmed: 1, SHA256: sum}
	f.report(match, proto.RevealMatch{Path: "/home/x/old.csv", PatternID: "email", Count: 1})
	body := func(action, sum string) string {
		return `{"action":"` + action + `","path":"/home/x/cards.csv","sha256":"` + sum + `"}`
	}

	// Who may, on what: nothing refused reaches the endpoint.
	for name, c := range map[string]struct {
		user *store.User
		body string
		want int
	}{
		"no permission":     {f.approver, body("delete", sum), 403},
		"unknown action":    {f.requester, body("run", sum), 400},
		"no such finding":   {f.requester, `{"action":"delete","path":"/etc/passwd","sha256":"` + sum + `"}`, 404},
		"another hash":      {f.requester, body("delete", other), 409},
		"notice, other":     {f.requester, body("notify", other), 409},
		"no hash":           {f.requester, body("quarantine", ""), 409},
		"finding sans hash": {f.requester, `{"action":"delete","path":"/home/x/old.csv","sha256":""}`, 409},
		"not in quarantine": {f.requester, `{"action":"restore","file_id":"rq-nothing-here"}`, 404},
		"notice sans title": {f.requester, body("notify", sum), 400},
	} {
		if w := f.do(c.user, revealFilesRoute, c.body); w.Code != c.want {
			t.Errorf("%s: %d %s, want %d", name, w.Code, w.Body, c.want)
		}
	}
	f.level(0)
	if w := f.do(f.requester, revealFilesRoute, body("delete", sum)); w.Code != 422 || !strings.Contains(w.Body.String(), "1.11.0") {
		t.Errorf("an agent too old: %d %s", w.Code, w.Body)
	}
	f.level(1)
	if len(f.agents.sent) != 0 {
		t.Fatalf("sent %+v", f.agents.sent)
	}

	start := func(body string) revealFileResponse {
		t.Helper()
		w := f.do(f.requester, revealFilesRoute, body)
		if w.Code != http.StatusAccepted {
			t.Fatalf("%s: %d %s", body, w.Code, w.Body)
		}
		var out revealFileResponse
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	result := func(agent, id string, ok bool, detail string) {
		t.Helper()
		if err := f.s.consumeRevealFileResult(f.ctx, proto.AgentActionResult{AgentID: agent, ActionID: id, Kind: proto.KindRevealFile, OK: ok, Detail: detail}); err != nil {
			t.Fatal(err)
		}
	}

	// A failed quarantine leaves the finding; sent is not done.
	q := start(body("quarantine", sum))
	cmd := f.agents.last()
	if cmd.Cmd != proto.CmdRevealFile || cmd.ActionID != q.ID || cmd.RevealFile == nil || cmd.RevealFile.Path != "/home/x/cards.csv" || cmd.RevealFile.SHA256 != sum || cmd.RevealFile.ID == "" {
		t.Fatalf("command %+v", cmd)
	}
	if a := f.action(q.ID); a.State != store.RevealFileStarted || a.InQuarantine {
		t.Errorf("before the endpoint reported: %+v", a)
	}
	if w := f.do(f.requester, revealFilesRoute, body("delete", sum)); w.Code != 409 {
		t.Errorf("a second action meanwhile: %d %s", w.Code, w.Body)
	}
	result("agt-somebody-else", q.ID, true, "")
	if a := f.action(q.ID); a.State != store.RevealFileStarted {
		t.Errorf("another endpoint's result was taken: %+v", a)
	}
	result(f.agent, q.ID, false, "the file has changed")
	if a := f.action(q.ID); a.State != store.RevealFileFailed || a.Detail != "the file has changed" || len(f.findings()) != 2 {
		t.Errorf("after a failure: %+v, %d findings", a, len(f.findings()))
	}

	// Quarantined, restored, and back to nothing.
	q = start(body("quarantine", sum))
	id := f.agents.last().RevealFile.ID
	result(f.agent, q.ID, true, "moved")
	if a := f.action(q.ID); a.State != store.RevealFileDone || !a.InQuarantine || len(f.findings()) != 1 {
		t.Errorf("after quarantine: %+v, %d findings", a, len(f.findings()))
	}
	if err := f.st.PurgeRevealFiles(f.ctx, 0); err != nil {
		t.Fatal(err)
	}
	if a := f.action(q.ID); !a.InQuarantine {
		t.Error("the record of a file still in quarantine was purged")
	}
	res := start(`{"action":"restore","file_id":"` + id + `","path":"/etc/shadow"}`)
	if job := f.agents.last().RevealFile; job.Op != proto.RevealFileRestore || job.ID != id || job.Path != "" || job.SHA256 != sum {
		t.Errorf("restore sent %+v", job)
	}
	result(f.agent, res.ID, true, "restored")
	if f.action(q.ID).InQuarantine {
		t.Error("still in quarantine after a restore")
	}
	if err := f.st.PurgeRevealFiles(f.ctx, time.Hour); err != nil || f.action(q.ID).ID == "" {
		t.Error("recent actions were purged", err)
	}
	if err := f.st.PurgeRevealFiles(f.ctx, 0); err != nil || f.action(q.ID).ID != "" {
		t.Error("old actions were kept", err)
	}

	// No answer is said to be that, and a late report still counts.
	f.report(match)
	f.agents.reply = func(proto.AgentCommand) (proto.AgentCommandResult, error) {
		return proto.AgentCommandResult{}, errors.New("timeout")
	}
	if w := f.do(f.requester, revealFilesRoute, body("delete", sum)); w.Code != http.StatusGatewayTimeout {
		t.Errorf("no answer: %d %s", w.Code, w.Body)
	}
	late := f.agents.last().ActionID
	if a := f.action(late); a.State != store.RevealFileNoAnswer {
		t.Errorf("no answer recorded as %+v", a)
	}
	result(f.agent, late, true, "deleted")
	if a := f.action(late); a.State != store.RevealFileDone || len(f.findings()) != 0 {
		t.Errorf("after a late report: %+v", a)
	}

	// A notification goes the way of every other one.
	f.agents.reply = func(proto.AgentCommand) (proto.AgentCommandResult, error) {
		return proto.AgentCommandResult{OK: true, Output: "notification shown"}, nil
	}
	f.report(match)
	n := start(`{"action":"notify","path":"/home/x/cards.csv","sha256":"` + sum + `","title":"Card numbers","message":"Move it"}`)
	if cmd := f.agents.last(); cmd.Cmd != "notify_user" || cmd.Notify == nil || cmd.Notify.Title != "Card numbers" || cmd.Notify.Kind != "notice" || cmd.RevealFile != nil {
		t.Errorf("notify sent %+v", cmd)
	}
	if a := f.action(n.ID); a.State != store.RevealFileDelivered || a.FinishedAt != nil {
		t.Errorf("notify recorded %+v", a)
	}

	// An approval policy for Reveal covers it, and names the file.
	policy := store.ApprovalPolicy{ID: idgen.New("apol-"), Name: idgen.New("reveal "), Module: "reveal", GroupIDs: []string{}, Enabled: true}
	if err := f.st.UpsertApprovalPolicy(f.ctx, policy); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteApprovalPolicy(context.Background(), policy.ID) })
	sent := len(f.agents.sent)
	w := f.do(f.requester, revealFilesRoute, body("delete", sum))
	if len(f.agents.sent) != sent || !strings.Contains(w.Body.String(), "pprov") {
		t.Errorf("under an approval policy: %d %s", w.Code, w.Body)
	}
}

func TestRevealLabels(t *testing.T) {
	f := newRevealFixture(t)
	sum, other := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	at := func(sum string) proto.RevealMatch {
		return proto.RevealMatch{Path: "/home/x/cards.csv", PatternID: "credit_card", Count: 1, Confirmed: 1, SHA256: sum}
	}
	body := func(sum, label string) string {
		return `{"path":"/home/x/cards.csv","sha256":"` + sum + `","label":"` + label + `","note":"n"}`
	}
	f.report(at(sum))
	if w := f.do(f.approver, revealLabelRoute, body(sum, "x")); w.Code != 403 {
		t.Errorf("without permission: %d", w.Code)
	}
	if w := f.do(f.requester, revealLabelRoute, body(other, "x")); w.Code != 409 {
		t.Errorf("for content nobody found: %d", w.Code)
	}
	if w := f.do(f.requester, revealLabelRoute, body(sum, strings.Repeat("x", 61))); w.Code != 400 {
		t.Errorf("too long: %d", w.Code)
	}
	if w := f.do(f.requester, revealLabelRoute, body(sum, "test data")); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	label := func() string { return f.findings()[0].Label }
	f.report(at(sum))
	if label() != "test data" {
		t.Error("lost on a rescan of the same file")
	}
	f.report()
	if err := f.st.PurgeRevealFiles(f.ctx, time.Hour); err != nil {
		t.Fatal(err)
	}
	f.report(at(sum))
	if label() != "test data" {
		t.Error("lost when one scan did not see the file")
	}
	f.report(at(other))
	if label() != "" {
		t.Error("kept for other content")
	}
	f.report(at(sum))
	if label() != "" {
		t.Error("came back after the file had changed")
	}
	f.do(f.requester, revealLabelRoute, body(sum, "test data"))
	if f.do(f.requester, revealLabelRoute, body(sum, "")); label() != "" {
		t.Error("not removed")
	}
	f.report(at(""))
	if w := f.do(f.requester, revealLabelRoute, body("", "x")); w.Code != 400 || !strings.Contains(w.Body.String(), "1.11.0") {
		t.Errorf("a finding without a hash: %d %s", w.Code, w.Body)
	}
}

// An agent too old for a rule is shown as that, never as having found nothing.
func TestRevealOldAgents(t *testing.T) {
	f := newRevealFixture(t)
	scan := func(rule store.RevealRule) (store.RevealScan, []proto.AgentCommand) {
		t.Helper()
		if err := validateRevealRule(&rule); err != nil {
			t.Fatal(err)
		}
		if err := f.st.UpsertRevealRule(f.ctx, rule); err != nil {
			t.Fatal(err)
		}
		f.agents.sent = nil
		ctx := auth.WithUser(f.ctx, f.requester)
		if _, _, err := f.s.dispatchRevealRule(ctx, rule, map[string]bool{f.agent: true}, true); err != nil {
			t.Fatal(err)
		}
		scans, err := f.st.ListRevealScans(f.ctx, rule.ID)
		if err != nil || len(scans) != 1 {
			t.Fatal(scans, err)
		}
		return scans[0], f.agents.sent
	}
	near := f.rule
	near.PatternGroups = []proto.RevealGroup{{Patterns: []string{"credit_card", "email"}}}
	if sc, sent := scan(near); len(sent) != 0 || !strings.HasPrefix(sc.Error, "not supported") {
		t.Errorf("groups to an old agent: %+v %+v", sc, sent)
	}
	if sc, sent := scan(f.rule); len(sent) != 1 || sc.Error != "" || !strings.Contains(sc.Note, "PDF") {
		t.Errorf("the default set to an old agent: %+v", sc)
	}
	some := f.rule
	some.Extensions = []string{"PDF", "txt"}
	if sc, sent := scan(some); len(sent) != 1 || strings.Join(sent[0].Reveal.Extensions, ",") != "txt" || !strings.Contains(sc.Note, "PDF") {
		t.Errorf("pdf and txt to an old agent: %+v %+v", sc, sent)
	}
	some.Extensions = []string{"pdf"}
	if sc, sent := scan(some); len(sent) != 0 || !strings.HasPrefix(sc.Error, "not supported") {
		t.Errorf("only pdf to an old agent: %+v %+v", sc, sent)
	}
	some.Extensions = []string{"txt"}
	if sc, sent := scan(some); len(sent) != 1 || sc.Note != "" {
		t.Errorf("txt to an old agent: %+v", sc)
	}
	f.level(1)
	if sc, sent := scan(near); len(sent) != 1 || sc.Error+sc.Note != "" || len(sent[0].Reveal.PatternGroups) != 1 || sent[0].Reveal.PatternGroups[0].Within != 200 {
		t.Errorf("groups to a new agent: %+v %+v", sc, sent)
	}
	f.report()
	if scans, _ := f.st.ListRevealScans(f.ctx, f.rule.ID); scans[0].Unreadable != 2 {
		t.Errorf("unreadable files are not shown: %+v", scans[0])
	}
}

func TestValidateRevealGroups(t *testing.T) {
	custom := proto.RevealPattern{ID: "custom-1", Name: "x", Regex: "x"}
	for name, c := range map[string]struct {
		group proto.RevealGroup
		ok    bool
	}{
		"two":           {proto.RevealGroup{Patterns: []string{"email", "custom-1"}, Within: 50}, true},
		"one":           {proto.RevealGroup{Patterns: []string{"email"}, Within: 50}, false},
		"twice":         {proto.RevealGroup{Patterns: []string{"email", "email"}, Within: 50}, false},
		"not its own":   {proto.RevealGroup{Patterns: []string{"email", "iban"}, Within: 50}, false},
		"too far":       {proto.RevealGroup{Patterns: []string{"email", "custom-1"}, Within: 1 << 30}, false},
		"negative":      {proto.RevealGroup{Patterns: []string{"email", "custom-1"}, Within: -1}, false},
		"no such thing": {proto.RevealGroup{Patterns: []string{"email", "nope"}, Within: 1}, false},
	} {
		rule := store.RevealRule{Name: "r", Roots: map[string][]string{"linux": {"/"}}, PatternIDs: []string{"email"},
			CustomPatterns: []proto.RevealPattern{custom}, PatternGroups: []proto.RevealGroup{c.group}}
		if err := validateRevealRule(&rule); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	rule := store.RevealRule{Name: "r", Roots: map[string][]string{"linux": {"/"}}, PatternIDs: []string{"email"},
		CustomPatterns: []proto.RevealPattern{{ID: "email", Regex: "x"}}}
	if validateRevealRule(&rule) == nil {
		t.Error("a custom pattern took a built-in one's id")
	}
}
