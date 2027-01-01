package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/groups"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// An endpoint that was offline when a scheduled survey ran on the others
// counted as surveyed, and waited out the whole interval.
func TestScheduledSurveyCatchesUpWithEndpointsThatWereOffline(t *testing.T) {
	s, st, ids := rolloutFixture(t)
	s.nc = &gonats.Conn{}
	ctx := context.Background()
	who, err := st.CreateLocalUser(ctx, idgen.New("usr-"), idgen.New("surveyor-"), "", "survey test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), who.ID) })
	s.auth = auth.New(ctx, st, nil, false, slog.Default())
	if _, err := st.SetUserAdmin(ctx, who.ID, true); err != nil {
		t.Fatal(err)
	}
	pool, err := pgxpool.New(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	wait, poll := agentReconnectWait, agentReconnectPoll
	t.Cleanup(func() { agentReconnectWait, agentReconnectPoll = wait, poll })
	agentReconnectWait, agentReconnectPoll = 0, 0
	here, away := ids[0], ids[1]
	if _, err := pool.Exec(ctx, `UPDATE agents SET last_heartbeat = now() - interval '1 day' WHERE agent_id = $1`, away); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var sent []string
	reply := error(nil)
	s.agentRequest = func(_ context.Context, subject string, payload []byte) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		if reply != nil {
			return nil, reply
		}
		sent = append(sent, subject)
		return json.Marshal(proto.AgentCommandResult{OK: true})
	}
	n := store.NetworkSurvey{ID: idgen.New("nsv-"), Name: "s", Enabled: true, AgentIDs: []string{here, away}, Subnets: []string{"10.0.0.0/24"},
		Protocols: []string{proto.NetSurveyModbus}, IntervalHours: 720, PacketsPerSecond: 20, Concurrency: 8, TimeoutMillis: 1000, BudgetSeconds: 60, CreatedBy: who.Username}
	if err := st.SaveNetworkSurvey(ctx, n); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = st.DeleteNetworkSurvey(context.Background(), n.ID) })
	// age moves the survey's last run and its runs back in time.
	age := func() {
		for _, q := range []string{`UPDATE network_surveys SET last_run_at = last_run_at - interval '1 hour' WHERE id = $1`,
			`UPDATE network_survey_runs SET started_at = started_at - interval '1 hour' WHERE survey_id = $1`} {
			if _, err := pool.Exec(ctx, q, n.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	tick := func(want ...string) {
		t.Helper()
		sent = nil
		s.runDueNetSurveys(ctx)
		if len(sent) != len(want) {
			t.Fatalf("sent to %v, want %v", sent, want)
		}
		for _, id := range want {
			if !slices.ContainsFunc(sent, func(sub string) bool { return strings.Contains(sub, id) }) {
				t.Fatalf("sent to %v, want %v", sent, want)
			}
		}
	}
	finish := func() {
		if _, err := pool.Exec(ctx, `UPDATE network_survey_runs SET status = 'succeeded', finished_at = now() WHERE survey_id = $1 AND status = 'running'`, n.ID); err != nil {
			t.Fatal(err)
		}
	}

	tick(here)
	finish()
	age()
	before, err := st.GetNetworkSurvey(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	tick() // still offline

	if err := st.RecordHeartbeat(ctx, away, time.Now()); err != nil {
		t.Fatal(err)
	}
	// Online, but the broker knows nobody by that name: still owed.
	reply = gonats.ErrNoResponders
	tick()
	reply = nil
	tick() // just tried
	age()
	tick(away)
	tick() // running
	finish()
	age()
	tick() // it has had its run

	after, err := st.GetNetworkSurvey(ctx, n.ID)
	if err != nil {
		t.Fatal(err)
	}
	if moved := before.LastRunAt.Sub(*after.LastRunAt); moved != 2*time.Hour {
		t.Errorf("catching up moved the schedule: %v", moved)
	}

	// One that may have received it is not sent it twice.
	if _, err := pool.Exec(ctx, `UPDATE network_surveys SET last_run_at = now() - interval '721 hours' WHERE id = $1`, n.ID); err != nil {
		t.Fatal(err)
	}
	reply = context.DeadlineExceeded
	tick()
	age()
	reply = nil
	tick()
}

// A scan whose start was not answered in time may be running: it must stay
// open, so that it can be cancelled and its schedule waits for it.
func TestYaraScanThatMayHaveStartedStaysOpen(t *testing.T) {
	f := newMCPFixture(t)
	wait, poll := agentReconnectWait, agentReconnectPoll
	t.Cleanup(func() { agentReconnectWait, agentReconnectPoll = wait, poll })
	agentReconnectWait, agentReconnectPoll = 0, 0
	rule := f.yaraRule()
	for _, c := range []struct {
		err    error
		status string
	}{{context.DeadlineExceeded, "dispatched"}, {gonats.ErrNoResponders, "failed"}} {
		f.s.agentRequest = func(context.Context, string, []byte) ([]byte, error) { return nil, c.err }
		sc := f.s.dispatchYaraScan(f.ctx, f.agent, "test", "", "", proto.YaraScanJob{ScanID: idgen.New("yscan-"),
			Rules: []proto.YaraRuleSpec{{ID: rule.ID, Name: rule.Name, Source: rule.Source}}, Paths: []string{"/etc"}, Origin: "manual"})
		got, err := f.st.GetYaraScan(f.ctx, sc.ID)
		if err != nil || got == nil {
			t.Fatal(err)
		}
		if sc.Status != c.status || got.Status != c.status || got.Error == "" || (got.FinishedAt != nil) != (c.status == "failed") {
			t.Errorf("%v: answered %q, stored %+v", c.err, sc.Status, got)
		}
		raw, _ := json.Marshal(proto.YaraScanReport{ScanID: sc.ID, AgentID: f.agent, FilesScanned: 3})
		if err := f.s.recordYaraReport(f.ctx, proto.SensorSnapshot{AgentID: f.agent, Data: raw}); err != nil {
			t.Fatal(err)
		}
		if got, err = f.st.GetYaraScan(f.ctx, sc.ID); err != nil || got.Status != "finished" || got.Error != "" {
			t.Errorf("after its report: %+v, %v", got, err)
		}
	}
}

func TestNoReplyReasonIsForPeople(t *testing.T) {
	for _, err := range []error{gonats.ErrNoResponders, gonats.ErrTimeout, gonats.ErrConnectionClosed, gonats.ErrDisconnected,
		gonats.ErrConnectionReconnecting, context.Canceled, context.DeadlineExceeded} {
		if got := noReplyReason(err); strings.Contains(got, "nats:") || strings.Contains(got, "context") {
			t.Errorf("%v reads as %q", err, got)
		}
		if said := strings.Contains(noReplyReason(err), "nothing was started"); said == mayHaveArrived(err) {
			t.Errorf("%v: %q", err, noReplyReason(err))
		}
	}
}

// A database error while reading a sensor was only logged, and every dynamic
// group on that sensor then had no members: a policy reached nobody, and the
// endpoints outside it lost their Enforce standing.
func TestGroupsAreNotEmptyBecauseASensorCouldNotBeRead(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	// Its own database: the table the sensors are in goes away.
	name := "groupread_" + strings.ReplaceAll(idgen.New(""), "-", "")[:16]
	if _, err := admin.Exec(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), `DROP DATABASE IF EXISTS `+name+` WITH (FORCE)`) })
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	st, err := store.Open(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	s := &Server{logger: slog.Default(), store: st, live: &liveConfig{}}
	if err := st.RecordFacts(ctx, proto.Facts{AgentID: "agt-1", Hostname: "one", OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}
	fields := []string{"installed_apps.name", "installed_apps.source", "services.name", "directory.user_groups"}
	resolve := func(field string) error {
		_, err := s.resolveGroupMembers(ctx, store.ComputerGroup{Kind: "dynamic", Rules: []groups.Rule{{Field: field, Op: groups.OpEquals, Value: "x"}}})
		return err
	}
	for _, f := range fields {
		if err := resolve(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	db, err := pgxpool.New(ctx, u.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if _, err := db.Exec(ctx, `DROP TABLE agent_sensor_data CASCADE`); err != nil {
		t.Fatal(err)
	}
	for _, f := range fields {
		if err := resolve(f); err == nil {
			t.Errorf("%s: unreadable, and the group is taken for empty", f)
		}
	}
}

// Samples are of the whole panel. Filtered by a group, its chart fell from
// the whole fleet's past values to the group's present one.
func TestPanelHistoryIsOfWhatThePanelCounts(t *testing.T) {
	s, st := saveRouteServer(t)
	ctx := context.Background()
	id := idgen.New("db-")
	panel := `{"id":"pn-1","title":"Endpoints","source":"endpoints","chart":"area"`
	save := func(panels string) {
		t.Helper()
		if w := callSave(s.handleSaveDashboard, "PUT", "/api/dashboards/"+id, id, `{"name":"d","panels":`+panels+`}`); w.Code != http.StatusOK {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	if err := st.UpsertDashboard(ctx, store.Dashboard{ID: id, Name: "d", CreatedBy: "tester", Panels: json.RawMessage("[" + panel + "}]")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteDashboard(context.Background(), id) })
	record := func() {
		t.Helper()
		for i := range 3 {
			if err := st.RecordPanelSample(ctx, id, "pn-1", time.Now().Add(-time.Duration(i+1)*time.Hour), 500, nil); err != nil {
				t.Fatal(err)
			}
		}
	}
	data := func(groups ...string) panelData {
		t.Helper()
		d, err := st.GetDashboard(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		panels, err := decodePanels(d.Panels)
		if err != nil {
			t.Fatal(err)
		}
		return s.evaluatePanel(ctx, id, panels[0], groups, 0)
	}
	record()
	if d := data(); len(d.History) != 4 || d.HistoryNote != "" {
		t.Errorf("unfiltered: %d points, %q", len(d.History), d.HistoryNote)
	}
	if d := data("cgrp-none"); len(d.History) != 1 || d.History[0].Value != 0 || d.HistoryNote == "" {
		t.Errorf("filtered by a group: %+v, %q", d.History, d.HistoryNote)
	}

	// How it looks does not change what was counted; what it counts does.
	save("[" + panel + `,"width":3}]`)
	save(`[{"id":"pn-1","title":"Renamed","source":"endpoints","chart":"area"}]`)
	if d := data(); len(d.History) != 4 {
		t.Errorf("after a change of looks: %d points", len(d.History))
	}
	for _, changed := range []string{`,"filter_column":"os","filter_value":"linux"}`, `,"group_ids":["cgrp-none"]}`, `}`} {
		save("[" + panel + changed + "]")
		if d := data(); len(d.History) != 1 {
			t.Errorf("now %s: %d points, of what it counted before", changed, len(d.History))
		}
		record()
	}
}

// Comply leaves a check under an exception out; the ticket's page called it
// failing.
func TestTriageContextLeavesOutExceptedChecks(t *testing.T) {
	s, st := saveRouteServer(t)
	ctx := context.Background()
	agent, policy := idgen.New("agt-tc-"), idgen.New("pol-tc-")
	if err := st.RecordFacts(ctx, proto.Facts{AgentID: agent, Hostname: "tc", OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), agent) })
	if err := st.UpsertCompliancePolicy(ctx, store.CompliancePolicy{ID: policy, Name: "Bench", OS: "linux", Checks: json.RawMessage("[]")}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteCompliancePolicy(context.Background(), policy) })
	title := "Accepted " + policy
	if err := st.ReplaceComplianceResults(ctx, agent, policy, []store.ComplianceResult{
		{AgentID: agent, PolicyID: policy, CheckID: "1", Title: title, Severity: "high", State: "fail"},
		{AgentID: agent, PolicyID: policy, CheckID: "2", Title: "Real", Severity: "low", State: "fail"},
		{AgentID: agent, PolicyID: policy, CheckID: "3", Title: "Fine", Severity: "low", State: "pass"},
	}); err != nil {
		t.Fatal(err)
	}
	e, err := st.CreateComplianceException(ctx, store.ComplianceException{ID: idgen.New("cex-"), Title: title, Reason: "accepted", CreatedBy: "tester"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = st.DeleteComplianceException(context.Background(), e.ID) })
	got, err := s.endpointCompliance(ctx, agent, 10)
	if err != nil {
		t.Fatal(err)
	}
	if want := []store.StateCount{{State: "excepted", Count: 1}, {State: "fail", Count: 1}, {State: "pass", Count: 1}}; !slices.Equal(got.Counts, want) {
		t.Errorf("counts %+v, want %+v", got.Counts, want)
	}
	if len(got.Failing) != 1 || got.Failing[0].Title != "Real" || got.Failing[0].Policy != "Bench" {
		t.Errorf("failing %+v", got.Failing)
	}
}

// Left out of an update, the platform became "any", so that a Linux policy
// reached the Windows endpoints of its group too.
func TestEnforcePolicyKeepsItsPlatform(t *testing.T) {
	s, st := saveRouteServer(t)
	ctx := context.Background()
	id := idgen.New("enf-")
	const settings = `"settings":[{"name":"x","rules":["f:/etc/hosts"],"remediate_linux":"true"}]`
	t.Cleanup(func() { _ = st.DeleteEnforcePolicy(context.Background(), id) })
	for _, c := range []struct{ body, os string }{
		{`{"name":"p",` + settings + `}`, ""}, // new, and for every platform
		{`{"name":"p","os":"linux",` + settings + `}`, "linux"},
		{`{"name":"renamed",` + settings + `}`, "linux"},
		{`{"name":"renamed","os":"",` + settings + `}`, ""},
	} {
		if w := callSave(s.handleSaveEnforcePolicy, "PUT", "/api/enforce/policies/"+id, id, c.body); w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.body, w.Code, w.Body)
		}
		if p, err := st.GetEnforcePolicy(ctx, id); err != nil || p == nil || p.OS != c.os {
			t.Errorf("%s: platform %+v, want %q (%v)", c.body, p, c.os, err)
		}
	}
}

// An endpoint keeps several kernels installed, each with the finding.
func TestVulnerablePackageIsCountedOncePerEndpoint(t *testing.T) {
	var g riskVulnGroup
	for _, r := range []struct {
		pkg, version string
		at           int
	}{{"kernel", "1", 0}, {"kernel", "2", 0}, {"kernel-core", "1", 0}, {"kernel", "3", 0}, {"kernel", "1", 1}} {
		g.add(store.AgentVulnRow{PackageName: r.pkg, PackageVersion: r.version}, r.at)
	}
	if want := []riskPackageCount{{"kernel", 2}, {"kernel-core", 1}}; !slices.Equal(g.Packages, want) {
		t.Errorf("%+v, want %+v", g.Packages, want)
	}
}
