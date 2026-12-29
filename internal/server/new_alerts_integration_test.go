package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/anomaly"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/saasmon"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func alertsFixture(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	s := &Server{logger: slog.Default(), store: st, live: &liveConfig{staleAfter: time.Hour}, syslog: &syslogSink{}, runs: newInflight()}
	s.auth = auth.New(ctx, st, nil, false, slog.Default())
	return s, st
}

func keepSetting(t *testing.T, st *store.Store, key string) {
	t.Helper()
	prev, err := st.GetSetting(context.Background(), key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.SetSetting(context.Background(), key, prev, "test") })
}

// alertsFrom empties the integration queue and returns the alerts a source
// raised.
func alertsFrom(s *Server, source string) []integrationEvent {
	var out []integrationEvent
	for {
		select {
		case ev := <-s.integrations().queue:
			if ev.Type == "alert" && ev.Detail["source"] == source {
				out = append(out, ev)
			}
		default:
			return out
		}
	}
}

func guideKeys(t *testing.T, items []guideItem, err error) []string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, i := range items {
		out = append(out, i.key)
	}
	slices.Sort(out)
	return out
}

func TestSurveyOnlyDevicesAlertAndKeepTheirLabels(t *testing.T) {
	s, st := alertsFixture(t)
	ctx := context.Background()
	keepSetting(t, st, settingDiscoverAlerts)
	if err := st.SetSetting(ctx, settingDiscoverAlerts, "", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimNewSurveyDevices(ctx); err != nil { // other tests' leftovers
		t.Fatal(err)
	}
	n := time.Now().UnixNano()
	// Two networks of this test's own.
	netA, netB := fmt.Sprintf("10.%d.%d.", byte(n>>8), byte(n>>16)&0xfe), fmt.Sprintf("10.%d.%d.", byte(n>>8), byte(n>>16)|1)
	mac := func(i int) string {
		return fmt.Sprintf("00:11:32:%02x:%02x:%02x", byte(n>>8), byte(n>>16), i)
	}
	agent := "agt-" + strings.ReplaceAll(idgen.New(""), "-", "")[:32]
	survey := store.NetworkSurvey{ID: idgen.New("nsv-"), Name: "alerts", AgentIDs: []string{agent}, Subnets: []string{netA + "0/24"}, Protocols: []string{"snmp"}}
	if err := st.SaveNetworkSurvey(ctx, survey); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = st.DeleteNetworkSurvey(context.Background(), survey.ID)
		_, _ = st.PruneNetworkSurveyDevices(context.Background(), time.Now().Add(time.Hour))
	})
	dev := func(ip string, i int) proto.NetSurveyDevice {
		return proto.NetSurveyDevice{IP: ip, MAC: mac(i), Name: fmt.Sprintf("dev-%d", i), Protocols: []string{"snmp"}}
	}
	report := func(subnets []string, rep proto.NetSurveyReport) []integrationEvent {
		t.Helper()
		run := store.NetworkSurveyRun{ID: idgen.New("nsr-"), SurveyID: survey.ID, AgentID: agent, Status: "running", Subnets: subnets, BudgetSeconds: 60}
		if err := st.CreateNetworkSurveyRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		rep.RunID, rep.Probes, rep.HostsPlanned = run.ID, 254, 254
		raw, _ := json.Marshal(rep)
		if err := s.recordNetSurveyReport(ctx, proto.SensorSnapshot{AgentID: agent, Sensor: proto.SensorNetSurvey, Timestamp: time.Now(), Data: raw}); err != nil {
			t.Fatal(err)
		}
		return alertsFrom(s, "Discover")
	}
	both := []string{netA + "0/24", netB + "0/24"}

	// The first look: a baseline, however many there are. It ran out of time.
	first := []proto.NetSurveyDevice{dev(netA+"1", 1), dev(netA+"2", 2), {IP: netA + "3", Protocols: []string{"snmp"}}}
	if got := report(survey.Subnets, proto.NetSurveyReport{Devices: first, TimedOut: true}); len(got) != 0 {
		t.Fatalf("the first survey of a network alerted: %+v", got)
	}
	// Again, with one more device: one alert for it.
	if got := report(survey.Subnets, proto.NetSurveyReport{Devices: append(first, dev(netA+"4", 4))}); len(got) != 1 ||
		!strings.Contains(got[0].Title, "dev-4") || !strings.Contains(got[0].Body, netA+"4") || got[0].Severity != "warning" {
		t.Fatalf("a new device: %+v", got)
	}
	if got := report(survey.Subnets, proto.NetSurveyReport{Devices: append(first, dev(netA+"4", 4))}); len(got) != 0 {
		t.Fatalf("announced again: %+v", got)
	}
	// A network added to the survey is a first look at it, also after a run
	// that was refused it.
	if got := report(both, proto.NetSurveyReport{Refused: []proto.NetSurveyRefusal{{Subnet: both[1], Reason: "not attached"}}}); len(got) != 0 {
		t.Fatalf("%+v", got)
	}
	if got := report(both, proto.NetSurveyReport{Devices: []proto.NetSurveyDevice{dev(netB+"1", 101), dev(netB+"2", 102)}}); len(got) != 0 {
		t.Fatalf("the first look at an added network alerted: %+v", got)
	}
	// Many at once are one alert.
	var many []proto.NetSurveyDevice
	for i := 10; i < 20; i++ {
		many = append(many, dev(fmt.Sprintf("%s%d", netA, i), i))
	}
	if got := report(both, proto.NetSurveyReport{Devices: many}); len(got) != 1 || !strings.HasPrefix(got[0].Title, "10 new devices") {
		t.Fatalf("ten new devices: %+v", got)
	}
	// Alerts off: silent, and still silent about it once back on.
	_ = st.SetSetting(ctx, settingDiscoverAlerts, "off", "test")
	if got := report(both, proto.NetSurveyReport{Devices: []proto.NetSurveyDevice{dev(netA+"30", 30)}}); len(got) != 0 {
		t.Fatalf("alerted while off: %+v", got)
	}
	_ = st.SetSetting(ctx, settingDiscoverAlerts, "", "test")
	s.alertNewSurveyDevices(ctx)
	if got := alertsFrom(s, "Discover"); len(got) != 0 {
		t.Fatalf("announced the backlog: %+v", got)
	}

	// Label and ignore the one known only by address, through the API.
	admin := &store.User{ID: "usr-alerts", Username: "alerts-admin", IsAdmin: true}
	key := "ip:" + netA + "3"
	mux := http.NewServeMux()
	mux.HandleFunc("PUT /api/discover/devices/{mac}", s.handleUpdateNetworkDevice)
	req := httptest.NewRequest("PUT", "/api/discover/devices/ip%3A"+netA+"3", strings.NewReader(`{"label":"Boiler","ignored":true}`))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req.WithContext(auth.WithUser(ctx, admin)))
	if w.Code != http.StatusNoContent {
		t.Fatalf("label: %d %s", w.Code, w.Body)
	}
	hosts := map[string]discoveredHost{}
	for _, h := range s.withSurveyDevices(ctx, nil) {
		hosts[h.Key] = h
	}
	if h := hosts[key]; h.Label != "Boiler" || !h.Ignored || h.New || !h.Surveyed || h.FirstSeen == nil {
		t.Errorf("the labelled device: %+v", h)
	}
	if !hosts[mac(4)].New || hosts[mac(1)].New {
		t.Errorf("new: dev-4 %v, dev-1 %v; want only dev-4", hosts[mac(4)].New, hosts[mac(1)].New)
	}
}

func TestAnomalyPatternIsAnnouncedOnce(t *testing.T) {
	s, st := alertsFixture(t)
	ctx := context.Background()
	keepSetting(t, st, settingAnomalyPatternsSeeded)
	osName := "pattern" + idgen.New("")[:8]
	const key = "services_failed-high"
	t.Cleanup(func() { _ = st.CloseAnomalyPattern(context.Background(), key) })
	now := time.Now()
	var ids []string
	hot := func() string {
		t.Helper()
		id := "agt-" + strings.ReplaceAll(idgen.New(""), "-", "")[:32]
		if err := st.RecordFacts(ctx, proto.Facts{AgentID: id, Timestamp: now.UTC(), Hostname: "host-" + id[4:10], OS: osName}); err != nil {
			t.Fatal(err)
		}
		if err := st.RecordHeartbeat(ctx, id, now.UTC()); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), id) })
		a := store.Anomaly{ID: idgen.New("anom-"), AgentID: id, Metric: "services_failed", Direction: anomaly.High, StartedAt: now, LastSeenAt: now, Severity: anomaly.SevHigh, Score: 12}
		if ok, err := st.OpenAnomaly(ctx, a); err != nil || !ok {
			t.Fatal(ok, err)
		}
		ids = append(ids, a.ID)
		return a.ID
	}
	pass := func(at time.Time) []integrationEvent {
		t.Helper()
		if err := s.trackAnomalyPatterns(ctx, at); err != nil {
			t.Fatal(err)
		}
		var out []integrationEvent
		for _, ev := range alertsFrom(s, anomaliesSource) {
			if ev.Detail["pattern"] == key {
				out = append(out, ev)
			}
		}
		return out
	}

	// Two playbooks start on it: one whose group was deleted, which must
	// reach nothing, and one on these endpoints.
	admin, err := st.CreateLocalUser(ctx, idgen.New("usr-"), "admin-"+osName, "", "admin")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), admin.ID) })
	if _, err := st.SetUserAdmin(ctx, admin.ID, true); err != nil {
		t.Fatal(err)
	}
	g, err := st.UpsertComputerGroup(ctx, store.ComputerGroup{ID: idgen.New("cgrp-"), Name: "Gone " + osName, Kind: "static", MatchMode: "all"})
	if err != nil {
		t.Fatal(err)
	}
	playbook := func(groupID string) (string, string) {
		t.Helper()
		pb := store.Playbook{ID: idgen.New("pb-"), Name: "p " + osName, OS: osName, GroupID: groupID, Enabled: true,
			Steps: []byte(`[{"id":"pbs-1","kind":"wait","seconds":1}]`), UpdatedBy: admin.Username}
		if err := st.UpsertPlaybook(ctx, pb, nil); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeletePlaybook(context.Background(), pb.ID) })
		tr, err := st.CreatePlaybookTrigger(ctx, store.PlaybookTrigger{ID: idgen.New("pbt-"), PlaybookID: pb.ID, Kind: store.TriggerEvent,
			Enabled: true, Source: "anomalies", TitleMatch: "failed services", CreatedBy: admin.Username})
		if err != nil {
			t.Fatal(err)
		}
		return pb.ID, tr.ID
	}
	orphan, orphanTrigger := playbook(g.ID)
	fine, fineTrigger := playbook("")
	if _, _, err := st.DeleteComputerGroupAndOrphans(ctx, g.ID); err != nil {
		t.Fatal(err)
	}

	// Switched on with a pattern already open: recorded, not announced.
	a, b := hot(), hot()
	_ = st.SetSetting(ctx, settingAnomalyPatternsSeeded, "", "test")
	if got := pass(now); len(got) != 0 {
		t.Fatalf("an upgrade announced what was already there: %+v", got)
	}
	items, err := s.guideAnomalies(ctx)
	if got := guideKeys(t, items, err); !slices.Contains(got, key) {
		t.Fatalf("Guide: %v", got)
	}
	// Acknowledged by somebody: over at once.
	if _, err := st.AcknowledgeAnomalies(ctx, []string{a, b}, "jdoe", ""); err != nil {
		t.Fatal(err)
	}
	pass(now)
	items, err = s.guideAnomalies(ctx)
	if got := guideKeys(t, items, err); slices.Contains(got, key) {
		t.Fatalf("still in the Guide once acknowledged: %v", got)
	}

	// One endpoint is not a pattern; two are, and are announced once.
	c := hot()
	if got := pass(now); len(got) != 0 {
		t.Fatalf("one endpoint: %+v", got)
	}
	hot()
	got := pass(now)
	if len(got) != 1 || got[0].Title != "Failed services above normal on 2 endpoint(s)" || got[0].Severity != "warning" ||
		got[0].Link != "/anomalies?group="+key+"#anomalies" || got[0].Detail["endpoints"] != 2 {
		t.Fatalf("a pattern opened: %+v", got)
	}
	hot()
	if got := pass(now.Add(5 * time.Minute)); len(got) != 0 {
		t.Fatalf("announced again as it grew: %+v", got)
	}

	deadline := time.Now().Add(10 * time.Second)
	fired := func(id string) int {
		tr, err := st.GetPlaybookTrigger(ctx, id)
		if err != nil || tr == nil {
			t.Fatal(err)
		}
		return tr.FireCount
	}
	runs := func(playbookID string) int {
		list, err := st.ListPlaybookRuns(ctx, 200)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range list {
			if r.PlaybookID == playbookID {
				n++
			}
		}
		return n
	}
	for (fired(orphanTrigger) == 0 || runs(fine) == 0) && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(200 * time.Millisecond) // for a run that should not start
	if fired(fineTrigger) != 1 || runs(fine) != 1 {
		t.Errorf("the playbook on these endpoints: fired %d, ran %d; want once", fired(fineTrigger), runs(fine))
	}
	if fired(orphanTrigger) != 1 || runs(orphan) != 0 {
		t.Errorf("the playbook whose group was deleted: fired %d, ran %d; want no run", fired(orphanTrigger), runs(orphan))
	}

	// Down to one for a while and back within the hour: the same pattern.
	for _, id := range ids[3:] {
		if err := st.CloseAnomaly(ctx, id, now, false); err != nil {
			t.Fatal(err)
		}
	}
	pass(now.Add(10 * time.Minute))
	hot()
	if got := pass(now.Add(40 * time.Minute)); len(got) != 0 {
		t.Fatalf("flapped: %+v", got)
	}
	if got := pass(now.Add(2 * time.Hour)); len(got) != 0 {
		t.Fatalf("closed while it was big enough: %+v", got)
	}
	// Gone for over an hour, then back: a new one.
	if err := st.CloseAnomaly(ctx, c, now, false); err != nil {
		t.Fatal(err)
	}
	pass(now.Add(3 * time.Hour))
	pass(now.Add(4*time.Hour + time.Minute))
	hot()
	if got := pass(now.Add(5 * time.Hour)); len(got) != 1 {
		t.Fatalf("a new pattern after the old one closed: %+v", got)
	}
}

func TestAnomalySettings(t *testing.T) {
	s, st := alertsFixture(t)
	keepSetting(t, st, settingAnomalyTuning)
	ctx := auth.WithUser(context.Background(), &store.User{ID: "usr-tune", Username: "tune-admin", IsAdmin: true})
	put := func(body string) (int, map[string]anomalyMetricView) {
		t.Helper()
		w := httptest.NewRecorder()
		s.handlePutAnomalySettings(w, httptest.NewRequest("PUT", "/api/anomalies/settings", strings.NewReader(body)).WithContext(ctx))
		var out anomalySettingsResponse
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		by := map[string]anomalyMetricView{}
		for _, m := range out.Metrics {
			by[m.Metric] = m
		}
		return w.Code, by
	}
	code, got := put(`{"metrics":[]}`)
	if code != 200 || len(got) != len(anomaly.Metrics) || got["cpu"].BandWidth != anomaly.KOpen || got["cpu"].SustainMinutes != 120 {
		t.Fatalf("defaults: %d %+v", code, got)
	}
	code, got = put(`{"metrics":[{"metric":"cpu","band_width":6,"sustain_minutes":240},{"metric":"disk","band_width":4,"sustain_minutes":120}]}`)
	if code != 200 || got["cpu"].BandWidth != 6 || got["cpu"].SustainMinutes != 240 || got["memory"].BandWidth != 4 {
		t.Fatalf("tuned: %d %+v", code, got)
	}
	if raw, _ := st.GetSetting(ctx, settingAnomalyTuning); strings.Contains(raw, "disk") {
		t.Errorf("a metric at its defaults was stored: %s", raw)
	}
	for _, bad := range []string{`{}`, `nope`, `{"metrics":[{"metric":"cpu","band_width":1}]}`, `{"metrics":[{"metric":"cpu","band_width":13}]}`,
		`{"metrics":[{"metric":"cpu","sustain_minutes":29}]}`, `{"metrics":[{"metric":"cpu","sustain_minutes":721}]}`,
		`{"metrics":[{"metric":"humidity"}]}`, `{"metrics":[{"metric":"cpu"},{"metric":"cpu"}]}`} {
		if code, _ := put(bad); code != 400 {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}
	m, err := s.anomalyMetrics(ctx)
	if err != nil || m["cpu"].K() != 6 {
		t.Errorf("a refused change altered the tuning: %v %v", m["cpu"].K(), err)
	}

	// Detection uses it, reading as far back as the longer wait needs.
	id := idgen.New("agt-tune-")
	if err := st.UpsertOnRegister(ctx, id, proto.AgentInfo{Hostname: "tune", OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), id) })
	now := time.Now().Truncate(5 * time.Minute)
	var samples []store.AnomalySample
	for at := now.Add(-60 * time.Hour); !at.After(now); at = at.Add(5 * time.Minute) {
		v := 20.0
		if now.Sub(at) <= 7*time.Hour {
			v = 60
		}
		samples = append(samples, store.AnomalySample{AgentID: id, Metric: "cpu", At: at, Value: v})
	}
	if err := st.InsertAnomalySamples(ctx, samples); err != nil {
		t.Fatal(err)
	}
	if err := st.RollUpAnomalyHours(ctx, now.Add(-61*time.Hour), now); err != nil {
		t.Fatal(err)
	}
	if err := st.RecomputeAnomalyBaselines(ctx, now.Add(-anomaly.BaselineWindow), now); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		tune string
		open int
	}{{`[{"metric":"cpu","band_width":12}]`, 0}, {`[{"metric":"cpu","sustain_minutes":720}]`, 0}, {`[{"metric":"cpu","sustain_minutes":360}]`, 1}} {
		if code, _ := put(`{"metrics":` + c.tune + `}`); code != 200 {
			t.Fatal(code)
		}
		if err := s.detectAnomalies(ctx, now); err != nil {
			t.Fatal(err)
		}
		if rows, err := st.ListAnomalies(ctx, store.AnomalyFilter{State: "open", AgentID: id}); err != nil || len(rows) != c.open {
			t.Errorf("%s: %d open, want %d (%v)", c.tune, len(rows), c.open, err)
		}
	}
}

func TestSaaSScoreAlerts(t *testing.T) {
	s, st, _, app := saasFixture(t)
	ctx := context.Background()
	on := true
	setSaaS(t, st, saasSettings{Enabled: true, ScoreAlerts: &on})
	site := "site-" + app
	var agents []string
	for i, at := range []string{site, site, "other-" + app, "other-" + app} {
		id := idgen.New("agt-")
		if err := st.UpsertOnRegister(ctx, id, proto.AgentInfo{Hostname: fmt.Sprintf("saas-%d", i), OS: "linux", Site: at}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), id) })
		agents = append(agents, id)
	}
	// Timings in the first bucket score 100; in the last, 40.
	fast, slow := 0, proto.SaaSHistogramLen-1
	load := func(agent string, at time.Time, navs, bucket int) {
		t.Helper()
		if _, err := st.RecordSaaSBatch(ctx, agent, idgen.New("b-"), "1", []proto.SaaSAggregate{agg(app, at.Truncate(5*time.Minute), navs, bucket)}); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now().UTC()
	for _, a := range agents {
		load(a, now.Add(-48*time.Hour), 200, fast)
	}
	usual, err := s.saasScopeTotals(ctx, "", now.Add(-saasAlertBaseline), now.Add(-saasAlertWindow))
	if err != nil {
		t.Fatal(err)
	}
	if u := usual[saasScope{App: app}].score(saasmon.DefaultScoring); u.Score == nil || *u.Score != 100 || u.Endpoints != 4 || usual[saasScope{app, site}].Endpoints != 2 {
		t.Fatalf("the week before: %+v", usual)
	}
	pass := func(at time.Time) []string {
		t.Helper()
		if err := s.checkSaaSScores(ctx, at, usual); err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, ev := range alertsFrom(s, saasAlertSource) {
			if strings.Contains(ev.Title, app) {
				out = append(out, strings.TrimPrefix(ev.Title, "Integration "+app))
			}
		}
		slices.Sort(out)
		return out
	}
	want := func(what string, got []string, want ...string) {
		t.Helper()
		if !slices.Equal(got, want) {
			t.Fatalf("%s: %q, want %q", what, got, want)
		}
	}

	// Too few page loads, then enough from one endpoint only: no judgement.
	load(agents[0], now.Add(-10*time.Minute), 20, slow)
	want("20 page loads", pass(now))
	load(agents[0], now.Add(-10*time.Minute), 20, slow)
	want("one endpoint", pass(now))
	// One site falls while the rest of the fleet is fine.
	load(agents[1], now.Add(-10*time.Minute), 20, slow)
	load(agents[2], now.Add(-10*time.Minute), 300, fast)
	load(agents[3], now.Add(-10*time.Minute), 300, fast)
	want("one site", pass(now), "'s score fell to 40 at "+site)
	want("the next pass", pass(now.Add(5*time.Minute)))
	items, err := s.guideSaaS(ctx)
	if got := guideKeys(t, items, err); !slices.Contains(got, "score:"+app+":"+site) || slices.Contains(got, "score:"+app+":") {
		t.Fatalf("Guide: %v", got)
	}
	// The whole fleet falls: one alert, not another per site.
	later := now.Add(2 * time.Hour)
	for _, a := range agents {
		load(a, later.Add(-10*time.Minute), 50, slow)
	}
	want("the fleet", pass(later), "'s score fell to 40 across the fleet")
	// Nobody uses it for a few hours: nothing is known, nothing is said.
	want("no page loads", pass(later.Add(3*time.Hour)))
	// All well again.
	well := later.Add(6 * time.Hour)
	for _, a := range agents {
		load(a, well.Add(-10*time.Minute), 50, fast)
	}
	want("recovered", pass(well), " recovered across the fleet", " recovered at "+site)
	want("after that", pass(well))

	// Off: nothing opens, and what was open is dropped without a word.
	bad := well.Add(3 * time.Hour)
	for _, a := range agents {
		load(a, bad.Add(-10*time.Minute), 50, slow)
	}
	want("falls again", pass(bad), "'s score fell to 40 across the fleet")
	off := false
	setSaaS(t, st, saasSettings{Enabled: true, ScoreAlerts: &off})
	want("turned off", pass(bad))
	if left, err := st.ListSaaSScoreAlerts(ctx); err != nil || slices.ContainsFunc(left, func(a store.SaaSScoreAlert) bool { return a.AppID == app }) {
		t.Fatalf("left open while off: %+v %v", left, err)
	}
	// A silent day closes one quietly.
	setSaaS(t, st, saasSettings{Enabled: true, ScoreAlerts: &on})
	want("on again", pass(bad), "'s score fell to 40 across the fleet")
	want("a day without page loads", pass(bad.Add(25*time.Hour)))
	if left, _ := st.ListSaaSScoreAlerts(ctx); slices.ContainsFunc(left, func(a store.SaaSScoreAlert) bool { return a.AppID == app }) {
		t.Fatal("still open after a silent day")
	}
}

// Saving the older settings alone must not switch score alerts off, and a
// score hovering at the edge stays one alert.
func TestSaaSScoreSettingsAndHysteresis(t *testing.T) {
	at := func(score, loads int) saasScopeScore {
		var out saasScopeScore
		out.Score, out.Navigations, out.Endpoints = &score, int64(loads), 5
		return out
	}
	usual := at(90, 1000)
	open := &store.SaaSScoreAlert{Usual: 90}
	for _, c := range []struct {
		score int
		open  *store.SaaSScoreAlert
		want  saasVerdict
	}{{71, nil, saasSteady}, {70, nil, saasFell}, {71, open, saasSteady}, {79, open, saasSteady}, {80, open, saasRecovered}} {
		if got := judgeSaaSScore(at(c.score, 100), &usual, c.open, 20, 30); got != c.want {
			t.Errorf("score %d, open %v: %v, want %v", c.score, c.open != nil, got, c.want)
		}
	}
	if thin := at(90, 89); judgeSaaSScore(at(10, 100), &thin, nil, 20, 30) != saasUnknown || judgeSaaSScore(at(10, 100), nil, nil, 20, 30) != saasUnknown {
		t.Error("judged against too little history")
	}

	s, st, _, _ := saasFixture(t)
	setSaaS(t, st, saasSettings{Enabled: true})
	ctx := auth.WithUser(context.Background(), &store.User{ID: "usr-saas", Username: "saas-admin", IsAdmin: true})
	put := func(body string) (int, saasSettings) {
		w := httptest.NewRecorder()
		s.handlePutSaaSSettings(w, httptest.NewRequest("PUT", "/api/saas/settings", strings.NewReader(body)).WithContext(ctx))
		return w.Code, s.saasSettings(ctx)
	}
	if code, got := put(`{"enabled":true,"retention_days":30}`); code != 200 || !*got.ScoreAlerts || got.ScoreDrop != 20 || got.MinPageLoads != 30 {
		t.Fatalf("an older client's save: %d %+v", code, got)
	}
	if code, got := put(`{"enabled":true,"score_alerts":false,"score_drop":35,"min_page_loads":50}`); code != 200 || *got.ScoreAlerts || got.ScoreDrop != 35 || got.MinPageLoads != 50 {
		t.Fatalf("%d %+v", code, got)
	}
	if code, got := put(`{"enabled":true}`); code != 200 || *got.ScoreAlerts || got.ScoreDrop != 35 {
		t.Fatalf("an older client undid the choice: %d %+v", code, got)
	}
	for _, bad := range []string{`{"score_drop":4}`, `{"score_drop":81}`, `{"min_page_loads":9}`, `{"min_page_loads":-1}`} {
		if code, _ := put(bad); code != 400 {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}
}

// Changing an app's thresholds moves the hour and the week it is compared
// with together, and restates an open alert: it raises no alert, and
// announces no recovery, by itself.
func TestSaaSThresholdChangesRaiseNoAlert(t *testing.T) {
	s, st, first, app := saasFixture(t)
	ctx := context.Background()
	setSaaS(t, st, saasSettings{Enabled: true})
	second := idgen.New("agt-")
	if err := st.UpsertOnRegister(ctx, second, proto.AgentInfo{Hostname: "saas-2", OS: "linux"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), second) })
	load := func(at time.Time, bucket int) {
		t.Helper()
		for _, a := range []string{first, second} {
			if _, err := st.RecordSaaSBatch(ctx, a, idgen.New("b-"), "1", []proto.SaaSAggregate{agg(app, at.Truncate(5*time.Minute), 200, bucket)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	now := time.Now().UTC()
	usualAt := func(at time.Time) map[saasScope]saasScopeSums {
		t.Helper()
		u, err := s.saasScopeTotals(ctx, "", at.Add(-saasAlertBaseline), at.Add(-saasAlertWindow))
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	pass := func(at time.Time, usual map[saasScope]saasScopeSums) (out []string) {
		t.Helper()
		if err := s.checkSaaSScores(ctx, at, usual); err != nil {
			t.Fatal(err)
		}
		for _, ev := range alertsFrom(s, saasAlertSource) {
			if strings.HasPrefix(ev.Title, "Integration "+app) {
				out = append(out, strings.TrimPrefix(ev.Title, "Integration "+app))
			}
		}
		return out
	}
	tune := func(good, poor int) {
		t.Helper()
		a, err := st.GetSaaSApp(ctx, app)
		if err != nil {
			t.Fatal(err)
		}
		a.Scoring = saasmon.DefaultScoring
		a.Scoring.TTFBGoodMs, a.Scoring.TTFBPoorMs, a.Scoring.LoadGoodMs, a.Scoring.LoadPoorMs = good, poor, good, poor
		if _, err := st.UpdateSaaSApp(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	open := func() *store.SaaSScoreAlert {
		t.Helper()
		all, err := st.ListSaaSScoreAlerts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for i := range all {
			if all[i].AppID == app {
				return &all[i]
			}
		}
		return nil
	}

	// The app is as it always was; the week's sums were read before the
	// thresholds became far stricter (100 to 40).
	load(now.Add(-48*time.Hour), 2)
	load(now.Add(-10*time.Minute), 2)
	usual := usualAt(now)
	if got := pass(now, usual); len(got) != 0 {
		t.Fatalf("a steady app: %v", got)
	}
	tune(50, 100)
	later := time.Now().UTC().Add(saasAlertWindow + time.Minute)
	load(later.Add(-10*time.Minute), 2)
	for _, at := range []time.Time{time.Now().UTC(), later} {
		if got := pass(at, usual); len(got) != 0 {
			t.Fatalf("stricter thresholds alone raised %v", got)
		}
	}

	// A little slower is no fall by the thresholds then in force. Ones that
	// make it a fall judge only an hour measured wholly under them.
	tune(1000, 20000)
	hour := time.Now().UTC().Add(5 * time.Hour)
	load(hour.Add(-10*time.Minute), 4)
	usual = usualAt(hour)
	if got := pass(hour, usual); len(got) != 0 {
		t.Fatalf("not a fall: %v", got)
	}
	tune(300, 500)
	if got := pass(time.Now().UTC().Add(saasAlertWindow-time.Minute), usual); len(got) != 0 {
		t.Fatalf("an hour from before the change was judged by it: %v", got)
	}
	if got := pass(hour, usual); !slices.Equal(got, []string{"'s score fell to 40 across the fleet"}) {
		t.Fatalf("a fall by the new thresholds: %v", got)
	}

	// Open alert, thresholds changed: restated, not recovered.
	tune(100, 1000)
	if got := pass(hour.Add(time.Minute), usual); len(got) != 0 {
		t.Fatalf("changing the thresholds under an open alert announced %v", got)
	}
	if a := open(); a == nil || a.Usual == 100 || a.Scoring.TTFBPoorMs != 1000 || a.Score >= a.Usual {
		t.Fatalf("the open alert was not restated: %+v", a)
	}
	// By lenient ones there never was a fall: gone, without a word.
	tune(1000, 20000)
	if got := pass(hour.Add(2*time.Minute), usual); len(got) != 0 || open() != nil {
		t.Fatalf("lenient thresholds: %v, open %+v", got, open())
	}
}
