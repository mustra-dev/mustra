package server

import (
	"context"
	"encoding/json"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/debsec"
	"github.com/mustra-dev/mustra/internal/store"
)

// An advisory names several CVEs. Debian having settled the first says
// nothing about the others.
func TestAdvisoryStaysOpenWhileOneOfItsCVEsIs(t *testing.T) {
	old := http.DefaultTransport
	http.DefaultTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		entry := func(e map[string]string) any {
			return map[string]any{"releases": map[string]any{"bookworm": e}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"openssl": map[string]any{
			"CVE-2026-0001": entry(map[string]string{"status": "resolved", "fixed_version": "3.0.1-1"}),
			"CVE-2026-0002": entry(map[string]string{"status": "open", "nodsa": "Minor issue"}),
			"CVE-2026-0003": entry(map[string]string{"status": "open"}),
			"CVE-2026-0004": entry(map[string]string{"status": "resolved", "fixed_version": "3.0.9-1"}),
		}})
		return w.Result(), nil
	})
	t.Cleanup(func() { http.DefaultTransport = old })
	s := &Server{debsec: debsec.NewIndex()}
	if err := s.debsec.Refresh(context.Background(), map[string]bool{"openssl": true}); err != nil {
		t.Fatal(err)
	}
	for cves, want := range map[string]string{
		"CVE-2026-0001":                             "fixed in 3.0.1-1 (Debian backport)",
		"CVE-2026-0001 CVE-2026-0002":               "fixed in 3.0.1-1 (Debian backport)",
		"CVE-2026-0001 CVE-2026-0003":               "",
		"CVE-2026-0002 CVE-2026-0001 CVE-2026-0004": "",
		"CVE-2026-0003 CVE-2026-0001":               "",
	} {
		_, got := s.gradeOSFinding(store.VulnDetail{CVEIDs: strings.Fields(cves)}, "DSA-1-1", "Debian:12", "openssl", "3.0.2-1", "bookworm")
		if got != want {
			t.Errorf("%s: set aside as %q, want %q", cves, got, want)
		}
	}
}

// "above 50 %" on a chart split into bars is the label's share of all of
// it, not the number of endpoints.
func TestPercentThresholdOnStackedBars(t *testing.T) {
	d := panelData{Count: 80, allBars: []stackedBar{
		{Label: "linux", Parts: []seriesPoint{{Label: "fail", Value: 10}, {Label: "pass", Value: 50}}},
		{Label: "windows", Parts: []seriesPoint{{Label: "fail", Value: 10}, {Label: "pass", Value: 10}}},
	}}
	if got := thresholdValue(panelThreshold{Label: "Fail", Percent: true}, d); math.Abs(got-25) > 1e-9 {
		t.Errorf("share of the failing ones is %v, want 25", got)
	}
	if got := thresholdValue(panelThreshold{Label: "fail"}, d); got != 20 {
		t.Errorf("count of the failing ones is %v, want 20", got)
	}
	if got := thresholdValue(panelThreshold{Label: "fail", Percent: true}, panelData{}); got != 0 {
		t.Errorf("share of nothing is %v", got)
	}
}

// An address that can never equal one an endpoint reports would read as
// "all clear" for ever.
func TestAddressIndicators(t *testing.T) {
	f := newMCPFixture(t)
	who := f.user(auth.PermFleetRead, auth.PermSettingsManage)
	save := func(value string) (int, store.IOC) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"name": idgen.New("ioc-ip-"), "kind": "ip", "value": value, "enabled": false})
		w := f.route(who, "POST /api/hunt/iocs", "", string(body))
		var out store.IOC
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		if out.ID != "" {
			t.Cleanup(func() { _ = f.st.DeleteIOC(context.Background(), out.ID) })
		}
		return w.Code, out
	}
	for _, bad := range []string{"203.0.113.0/24", "203.0.113.42:443", "203.0.113", "[2001:db8::1]:443", "evil.example", "203.0.113.4, 203.0.113.5", "http://203.0.113.42/"} {
		if code, _ := save(bad); code != http.StatusBadRequest {
			t.Errorf("%q: %d, want 400", bad, code)
		}
	}
	seen := mustJSON(t, []proto.NeighborInfo{{IP: "203.0.113.42"}, {IP: "2001:db8::1"}})
	for in, want := range map[string]string{
		" 203.0.113.42 ":       "203.0.113.42",
		"::ffff:203.0.113.42":  "203.0.113.42",
		"2001:DB8:0:0:0:0:0:1": "2001:db8::1",
	} {
		code, ioc := save(in)
		if code != http.StatusOK || ioc.Value != want {
			t.Errorf("%q saved as %q (%d), want %q", in, ioc.Value, code, want)
		}
		// One saved before this was checked is matched all the same.
		if hits := matchNeighborIP(store.IOC{Value: strings.TrimSpace(in)}, seen); len(hits) != 1 || hits[0].value != want {
			t.Errorf("%q matched %+v", in, hits)
		}
	}
}

// One save can change what a file holds, its rights and its owner; each is
// a change of its own.
func TestIntegrityRecordsEveryKindOfChange(t *testing.T) {
	s := openIntegrityTestServer(t)
	ctx := context.Background()
	agent := idgen.New("agt-fim-")
	if err := s.store.RecordFacts(ctx, proto.Facts{AgentID: agent, Hostname: "fim-02", OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.store.DeleteAgent(context.Background(), agent) })
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	before := mustJSON(t, []proto.IntegrityFile{
		{Path: "/usr/bin/tool", Hash: a, Size: 1, Mode: "-rwxr-xr-x", Owner: "root", Group: "root"},
		{Path: "/etc/grew", Hash: a, Size: 1, Mode: "-rw-r--r--"},
		{Path: "/etc/shrank", Size: 90000000, Mode: "-rw-r--r--"},
		{Path: "/etc/hashed-now", Size: 5, Mode: "-rw-r--r--"},
		{Path: "/srv/in-place", Size: 90000000, Mode: "-rw-r--r--", Modified: "2026-10-01T00:00:00Z"},
		{Path: "/srv/still", Size: 90000000, Mode: "-rw-r--r--", Modified: "2026-10-01T00:00:00Z"},
		{Path: "/srv/no-time-before", Size: 90000000, Mode: "-rw-r--r--"},
		{Path: "/etc/unreadable", Size: 5, Mode: "-rw-r--r--", Modified: "2026-10-01T00:00:00Z"},
		{Path: "/etc/touched", Hash: a, Size: 5, Mode: "-rw-r--r--", Modified: "2026-10-01T00:00:00Z"},
	})
	if err := s.recordSnapshot(ctx, proto.SensorSnapshot{AgentID: agent, Sensor: proto.SensorIntegrity, Timestamp: time.Now(), Data: before}, time.Now()); err != nil {
		t.Fatal(err)
	}
	up, err := s.diffIntegritySnapshot(ctx, agent, mustJSON(t, []proto.IntegrityFile{
		{Path: "/usr/bin/tool", Hash: b, Size: 1, Mode: "urwxr-xr-x", Owner: "mallory", Group: "root"},
		{Path: "/etc/grew", Size: 90000000, Mode: "-rw-r--r--"},
		{Path: "/etc/shrank", Hash: b, Size: 1, Mode: "-rw-r--r--"},
		{Path: "/etc/hashed-now", Hash: b, Size: 5, Mode: "-rw-r--r--"},
		{Path: "/srv/in-place", Size: 90000000, Mode: "-rw-r--r--", Modified: "2026-10-02T00:00:00Z"},
		{Path: "/srv/still", Size: 90000000, Mode: "-rw-r--r--", Modified: "2026-10-01T00:00:00Z"},
		{Path: "/srv/no-time-before", Size: 90000000, Mode: "-rw-r--r--", Modified: "2026-10-02T00:00:00Z"},
		{Path: "/etc/unreadable", Size: 5, Mode: "-rw-r--r--", Modified: "2026-10-02T00:00:00Z"},
		{Path: "/etc/touched", Hash: a, Size: 5, Mode: "-rw-r--r--", Modified: "2026-10-02T00:00:00Z"},
	}), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range up.Changes {
		got = append(got, c.Path+" "+c.What+" "+c.Was[:min(9, len(c.Was))]+">"+c.Now[:min(12, len(c.Now))])
	}
	want := []string{
		"/usr/bin/tool contents aaaaaaaaa>bbbbbbbbbbbb",
		"/usr/bin/tool permissions -rwxr-xr->urwxr-xr-x",
		"/usr/bin/tool ownership root:root>mallory:root",
		"/etc/grew size 1>90000000",
		"/etc/shrank size 90000000>1",
		"/srv/in-place modification time 2026-10-0>2026-10-02T0",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// A held one-time schedule has no next time to skip to: it is switched off,
// not left on with nothing it would ever do.
func TestSkippedOneTimeScheduleIsSwitchedOff(t *testing.T) {
	f := newPatchDeployAuditFixture(t)
	ctx := context.Background()
	id, _, _ := heldPatchRun(t, f)
	past := time.Now().UTC().Add(-time.Minute).Truncate(time.Second)
	sched, err := f.st.GetPatchSchedule(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	sched.Kind, sched.TimeOfDay, sched.RunAt, sched.NextRunAt = "once", "", &past, &past
	if _, err := f.st.UpdatePatchSchedule(ctx, *sched); err != nil {
		t.Fatal(err)
	}
	f.s.runDuePatchSchedules(ctx)
	got, err := f.st.GetPatchSchedule(ctx, id)
	if err != nil || got.Enabled || got.NextRunAt != nil || got.LastRunAt != nil {
		t.Fatalf("after the skip: enabled %v, next %v, last %v (%v)", got.Enabled, got.NextRunAt, got.LastRunAt, err)
	}
	// Edited meanwhile, it keeps the time it was given.
	later := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	if err := f.st.SetPatchScheduleEnabled(ctx, id, true, &later); err != nil {
		t.Fatal(err)
	}
	if err := f.st.SkipHeldPatchSchedule(ctx, id, &past, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ = f.st.GetPatchSchedule(ctx, id); !got.Enabled || got.NextRunAt == nil || !got.NextRunAt.Equal(later) {
		t.Errorf("the skip undid an edit: %+v", got)
	}
}

// A pass over many endpoints takes minutes. What somebody changes about the
// policy meanwhile holds for the endpoints it has not reached yet, and the
// answers about settings that were replaced are not kept.
func TestEnforcePassFollowsAnEditMadeMeanwhile(t *testing.T) {
	f := newEnforceQuarantineFixture(t)
	members := []string{f.agent}
	for range enforceConcurrency + 4 {
		members = append(members, f.current(f.online("enfedit")))
	}
	group, elsewhere := f.staticGroup(members...), f.staticGroup(f.agent)
	for name, c := range map[string]struct {
		change  func(p store.EnforcePolicy)
		results bool // of the endpoints reached before it
	}{
		"to report": {func(p store.EnforcePolicy) {
			p.Mode = "report"
			_ = f.st.UpsertEnforcePolicy(f.ctx, p)
		}, true},
		"switched off": {func(p store.EnforcePolicy) {
			p.Enabled = false
			_ = f.st.UpsertEnforcePolicy(f.ctx, p)
		}, true},
		"to another group": {func(p store.EnforcePolicy) {
			p.GroupID = elsewhere
			_ = f.st.UpsertEnforcePolicy(f.ctx, p)
		}, true},
		"other settings": {func(p store.EnforcePolicy) {
			body := strings.Replace(enforceBody(p.Name, group, "enforce", ""), `"set-1"`, `"set-2"`, 1)
			f.route(f.author, "POST /api/enforce/policies", "", `{"id":"`+p.ID+`",`+body[1:])
		}, false},
		"deleted": {func(p store.EnforcePolicy) { _ = f.st.DeleteEnforcePolicy(f.ctx, p.ID) }, false},
	} {
		p := f.stored(f.policy(group, "").ID)
		var once sync.Once
		reply := f.sent.reply
		f.sent.take()
		f.sent.reply = func(cmd proto.AgentCommand) (proto.AgentCommandResult, error) {
			once.Do(func() { c.change(p) }) // the others wait for it
			return reply(cmd)
		}
		sum, err := f.s.runEnforcePolicyOn(f.ctx, p, "scheduler", nil)
		f.sent.reply = reply
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		sent := len(f.sent.take())
		if sent > enforceConcurrency || sum.Endpoints != sent {
			t.Errorf("%s: sent to %d of %d endpoints, reported as %d", name, sent, len(members), sum.Endpoints)
		}
		rows, err := f.st.ListEnforceResults(f.ctx, p.ID)
		if err != nil || (len(rows) > 0) != c.results {
			t.Errorf("%s: %d results kept (%v)", name, len(rows), err)
		}
		// Every attempt that was made is on record, kept result or not.
		audits, err := f.st.ListAuditEvents(f.ctx, "enforce.remediate", "", "", 500)
		if err != nil {
			t.Fatal(err)
		}
		attempts := 0
		for _, a := range audits {
			if strings.Contains(a.Detail, p.Name) {
				attempts++
			}
		}
		if attempts != sent {
			t.Errorf("%s: %d attempts on record of %d", name, attempts, sent)
		}
	}
}

func complianceFixture(t *testing.T) (f *mcpFixture, policy func(name string) store.CompliancePolicy, checksOf func(policyID string) int) {
	f = newMCPFixture(t)
	policy = func(name string) store.CompliancePolicy {
		t.Helper()
		p := store.CompliancePolicy{ID: idgen.New("pol-"), Name: name, OS: "linux", Source: "imported", Checks: []byte(`[{"id":"1","title":"One"}]`)}
		if err := f.st.UpsertCompliancePolicy(f.ctx, p); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteCompliancePolicy(context.Background(), p.ID) })
		if err := f.st.ReplaceComplianceResults(f.ctx, f.agent, p.ID, []store.ComplianceResult{{CheckID: "1", Title: "One", State: "fail"}}); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return f, policy, func(policyID string) int {
		t.Helper()
		rows, err := f.st.ComplianceResultsFor(f.ctx, f.agent, policyID)
		if err != nil {
			t.Fatal(err)
		}
		return len(rows)
	}
}

// "Its results are removed with it", says the page, and they are: also those
// of a run that was under way.
func TestDeletedPolicyLeavesNoResults(t *testing.T) {
	f, policy, checksOf := complianceFixture(t)
	p := policy("Deleted " + f.host)
	if err := f.st.RecordComplianceScore(f.ctx, store.ComplianceScore{AgentID: f.agent, PolicyID: p.ID, Score: 50, Pass: 1, Fail: 1}); err != nil {
		t.Fatal(err)
	}
	if err := f.st.DeleteCompliancePolicy(f.ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	if n := checksOf(p.ID); n != 0 {
		t.Errorf("%d results of a deleted policy", n)
	}
	history, err := f.st.ComplianceScoreHistory(f.ctx, 30, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range history {
		if h.PolicyID == p.ID {
			t.Errorf("a score of a deleted policy: %+v", h)
		}
	}
	if err := f.st.ReplaceComplianceResults(f.ctx, f.agent, p.ID, []store.ComplianceResult{{CheckID: "1", State: "fail"}}); err == nil {
		t.Error("a run that finished after the delete stored its results")
	}
	if n := checksOf(p.ID); n != 0 {
		t.Errorf("%d results came back", n)
	}
}

// An endpoint has one benchmark, the one for its OS version. Once it is
// scanned with another, nothing would ever refresh the old one's failures.
func TestScanReplacesTheResultsOfAnotherBenchmark(t *testing.T) {
	f, policy, checksOf := complianceFixture(t)
	old, now, general := policy("CIS Debian 12"), policy("CIS Debian 13"), policy("House rules "+f.host)
	reply := `{"ok":false,"error":"unknown command"}`
	f.s.agentRequest = func(context.Context, string, []byte) ([]byte, error) { return []byte(reply), nil }
	run := func(p store.CompliancePolicy) {
		f.s.runCompliance(f.ctx, p, []proto.ComplianceCheck{{ID: "1", Title: "One"}}, []store.AgentRecord{{AgentID: f.agent, Hostname: f.host}})
	}
	run(now)
	if checksOf(old.ID) != 1 {
		t.Error("a scan that failed dropped the results there were")
	}
	reply = `{"ok":true,"results":[{"id":"1","state":"pass"}]}`
	run(general)
	if checksOf(old.ID) != 1 || checksOf(now.ID) != 1 {
		t.Error("a general policy's run dropped a benchmark's results")
	}
	run(now)
	if o, n, g := checksOf(old.ID), checksOf(now.ID), checksOf(general.ID); o != 0 || n != 1 || g != 1 {
		t.Errorf("results of the old benchmark %d, its own %d, the general policy %d; want 0, 1, 1", o, n, g)
	}
}

func TestRevealResultsCountWhatIsNotListed(t *testing.T) {
	f := newRevealFixture(t)
	other := f.online("Elsewhere")
	mdmTestExec(t, `INSERT INTO reveal_matches (rule_id, agent_id, path, pattern_id, count, confirmed)
		SELECT $1, $2, '/srv/' || g, 'email', 9, 9 FROM generate_series(1, 2003) g`, f.rule.ID, f.agent)
	mdmTestExec(t, `INSERT INTO reveal_matches (rule_id, agent_id, path, pattern_id, count, confirmed)
		VALUES ($1, $2, '/srv/1', 'email', 1, 1), ($1, $2, '/srv/1', 'iban', 1, 1), ($1, $2, '/srv/2', 'email', 1, 0)`, f.rule.ID, other)
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM reveal_matches WHERE rule_id = $1`, f.rule.ID) })
	everyone := f.user(auth.PermFleetRead, auth.PermDeployManage)
	mine := f.scopedUser(f.staticGroup(other), auth.PermFleetRead, auth.PermDeployManage)
	for _, c := range []struct {
		who           *store.User
		query         string
		listed, total int
	}{
		{everyone, "?rule=" + f.rule.ID, 2000, 2006},
		{everyone, "?confirmed=1&rule=" + f.rule.ID, 2000, 2005},
		{everyone, "?host=elseWHERE&rule=" + f.rule.ID, 3, 3},
		{everyone, "?host=%25&rule=" + f.rule.ID, 0, 0},
		{mine, "?rule=" + f.rule.ID, 3, 3},
	} {
		w := serveGated(f.s, "GET /api/reveal/results", "GET", "/api/reveal/results"+c.query, "", c.who, nil)
		var out revealResultsResponse
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %d %s", c.query, w.Code, w.Body)
		}
		if len(out.Matches) != c.listed || out.Total != c.total {
			t.Errorf("%s: %d listed of %d, want %d of %d", c.query, len(out.Matches), out.Total, c.listed, c.total)
		}
	}
	for who, want := range map[*store.User]int{everyone: 2004, mine: 1} {
		var out revealOverviewResponse
		if err := json.Unmarshal(f.do(who, "GET /api/reveal/overview", "").Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		if got := out.Summary.ByRule[f.rule.ID]; got != want {
			t.Errorf("%d confirmed files of the rule, want %d", got, want)
		}
	}
}

func TestMDMCommandListSaysItIsCut(t *testing.T) {
	ts := newMDMTestServer(t)
	ts.enrolled(t, mdmUDIDA)
	mdmTestExec(t, `DELETE FROM mdm_commands WHERE udid = $1`, mdmUDIDA)
	mdmTestExec(t, `INSERT INTO mdm_commands (uuid, udid, request_type, payload, state)
		SELECT 'cut-' || g, $1, 'DeviceInformation', '', 'acknowledged' FROM generate_series(1, 203) g`, mdmUDIDA)
	rec := ts.call(t, ts.user(t, nil, auth.PermFleetRead), "GET /api/mdm/devices/{id}", mdmUDIDA, "")
	var out mdmDeviceResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if len(out.Commands) != 200 || out.CommandsTotal != 203 {
		t.Errorf("%d listed of %d, want 200 of 203", len(out.Commands), out.CommandsTotal)
	}
}
