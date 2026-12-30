package store

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

func parallelIngestStore(t *testing.T) *Store {
	t.Helper()
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	s, err := Open(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func parallelIngestAgent(t *testing.T, s *Store) string {
	t.Helper()
	agent := idgen.New("agt-")
	if err := s.UpsertOnRegister(context.Background(), agent, proto.AgentInfo{Hostname: "pi-" + agent, OS: "linux", Arch: "amd64", Version: "1"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteAgent(context.Background(), agent) })
	return agent
}

// inParallel runs f as eight endpoints at once and reports every error; a
// deadlock is one (Postgres ends one of the statements with 40P01).
func inParallel(t *testing.T, rounds int, f func(worker, round int) error) {
	t.Helper()
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Go(func() {
			for r := range rounds {
				if err := f(w, r); err != nil {
					t.Errorf("worker %d round %d: %v", w, r, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

// Endpoints on one OS report the same patches, each in its own order. Every
// round is two hours on, so every row is locked and written.
func TestPatchObservationsInParallelDoNotDeadlock(t *testing.T) {
	s := parallelIngestStore(t)
	ctx := context.Background()
	osName := idgen.New("os-")
	t.Cleanup(func() { _, _ = s.pool.Exec(ctx, `DELETE FROM patch_observations WHERE os = $1`, osName) })
	const patches = 200
	start := time.Now().UTC().Truncate(time.Second).Add(-1000 * time.Hour)
	inParallel(t, 15, func(w, r int) error {
		names, versions := make([]string, 0, patches+1), make([]string, 0, patches+1)
		for _, i := range rand.Perm(patches) {
			names, versions = append(names, fmt.Sprintf("pkg-%d", i)), append(versions, "2")
		}
		// Windows can list one update twice; that is one observation.
		names, versions = append(names, names[0]), append(versions, versions[0])
		return s.RecordPatchObservations(ctx, osName, names, versions, start.Add(time.Duration(r)*2*time.Hour))
	})
	var n int
	var last time.Time
	if err := s.pool.QueryRow(ctx, `SELECT count(*), min(last_seen) FROM patch_observations WHERE os = $1`, osName).Scan(&n, &last); err != nil {
		t.Fatal(err)
	}
	if want := start.Add(28 * time.Hour); n != patches || !last.Equal(want) {
		t.Errorf("%d observations last seen %s, want %d at %s", n, last, patches, want)
	}
}

// Two endpoints surveying one network find the same devices, some known by
// address and some by MAC, in different orders.
func TestNetworkSurveyReportsInParallelDoNotDeadlock(t *testing.T) {
	s := parallelIngestStore(t)
	ctx := context.Background()
	survey := NetworkSurvey{ID: idgen.New("nsv-"), Name: "parallel", AgentIDs: []string{"agt-a"}, Subnets: []string{"10.40.7.0/24"},
		Protocols: []string{"snmp"}, PacketsPerSecond: 20, Concurrency: 8, TimeoutMillis: 1500, BudgetSeconds: 60, SNMPVersion: "2c"}
	if err := s.SaveNetworkSurvey(ctx, survey); err != nil {
		t.Fatal(err)
	}
	prefix := idgen.New("")
	t.Cleanup(func() {
		_, _ = s.DeleteNetworkSurvey(ctx, survey.ID)
		_, _ = s.pool.Exec(ctx, `DELETE FROM network_survey_devices WHERE survey_id = $1`, survey.ID)
	})
	inParallel(t, 10, func(w, r int) error {
		run := NetworkSurveyRun{ID: idgen.New("nsr-"), SurveyID: survey.ID, AgentID: "agt-a", Status: "dispatched", Subnets: survey.Subnets, BudgetSeconds: 60}
		if err := s.CreateNetworkSurveyRun(ctx, run); err != nil {
			return err
		}
		var devs []NetworkSurveyDevice
		for _, i := range rand.Perm(30) {
			ip := fmt.Sprintf("%s-%d", prefix, i)
			d := NetworkSurveyDevice{Key: "ip:" + ip, IP: ip, DeviceType: "printer", Device: json.RawMessage(`{}`), AgentID: "agt-a", SurveyID: survey.ID}
			if rand.IntN(2) == 0 {
				d.MAC = "mac-" + ip
				d.Key = d.MAC
			}
			devs = append(devs, d)
		}
		run.Status = "succeeded"
		return s.FinishNetworkSurveyRun(ctx, run, devs, time.Now())
	})
}

// Endpoints share most of their components.
func TestSBOMReportsInParallelDoNotDeadlock(t *testing.T) {
	s := parallelIngestStore(t)
	ctx := context.Background()
	agents := make([]string, 8)
	for i := range agents {
		agents[i] = parallelIngestAgent(t, s)
	}
	eco := idgen.New("eco-")
	t.Cleanup(func() { _, _ = s.pool.Exec(ctx, `DELETE FROM sbom_components WHERE ecosystem = $1`, eco) })
	inParallel(t, 10, func(w, r int) error {
		var rows []SBOMComponentRow
		for _, i := range rand.Perm(150) {
			rows = append(rows, SBOMComponentRow{Ecosystem: eco, Name: fmt.Sprintf("lib-%d", i), Version: fmt.Sprint(r), Path: "/opt/app", Kind: "library",
				License: map[bool]string{true: "MIT"}[rand.IntN(2) == 0]})
		}
		return s.ReplaceAgentSBOM(ctx, SBOMScan{AgentID: agents[w], ScannedAt: time.Now(), StreamAt: time.Now()}, rows)
	})
}

// A message delivered again after a newer one was stored changes nothing;
// the same message again does no harm. The endpoint's clock has no say.
func TestLateSensorSnapshotDoesNotReplaceANewerOne(t *testing.T) {
	s := parallelIngestStore(t)
	ctx := context.Background()
	agent := parallelIngestAgent(t, s)
	base := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	record := func(streamAt, collectedAt time.Time, data string) bool {
		t.Helper()
		superseded, err := s.SensorSuperseded(ctx, agent, "disks", streamAt)
		if err != nil {
			t.Fatal(err)
		}
		stored, err := s.RecordSensorSnapshot(ctx, agent, "disks", collectedAt, streamAt, []byte(data))
		if err != nil {
			t.Fatal(err)
		}
		if stored == superseded {
			t.Errorf("%s: stored %v, but superseded %v", data, stored, superseded)
		}
		return stored
	}
	holds := func(want string) {
		t.Helper()
		rec, err := s.GetSensorData(ctx, agent, "disks")
		if err != nil || rec == nil {
			t.Fatalf("%v %v", rec, err)
		}
		if string(rec.Data) != want {
			t.Errorf("holds %s, want %s", rec.Data, want)
		}
	}
	// A row stored before the column existed.
	if err := s.UpsertSensorData(ctx, agent, "disks", base, []byte(`0`)); err != nil {
		t.Fatal(err)
	}
	if !record(base.Add(2*time.Second), base, `2`) {
		t.Error("first streamed snapshot refused")
	}
	if record(base.Add(time.Second), base.Add(time.Minute), `1`) {
		t.Error("an older snapshot replaced a newer one")
	}
	holds(`2`)
	if !record(base.Add(2*time.Second), base, `2`) {
		t.Error("the same message again was refused")
	}
	if !record(base.Add(3*time.Second), base.Add(-24*time.Hour), `3`) {
		t.Error("refused because the endpoint's clock went back")
	}
	// A live answer always applies, and leaves the mark alone.
	if err := s.UpsertSensorData(ctx, agent, "disks", base, []byte(`4`)); err != nil {
		t.Fatal(err)
	}
	holds(`4`)
	if record(base.Add(time.Second), base, `1`) {
		t.Error("an older snapshot was stored after a live answer")
	}
	// A broker clock that was a day ahead must not block a day of snapshots.
	if !record(time.Now().Add(24*time.Hour), base, `5`) || !record(time.Now(), base, `6`) {
		t.Error("a mark in the future was honoured")
	}
	holds(`6`)
}

func TestLateReportsDoNotReplaceNewerOnes(t *testing.T) {
	s := parallelIngestStore(t)
	ctx := context.Background()
	agent := parallelIngestAgent(t, s)
	newer := time.Now().UTC().Add(-time.Hour)
	older := newer.Add(-time.Minute)

	rule := idgen.New("rvl-")
	if err := s.UpsertRevealRule(ctx, RevealRule{ID: rule, Name: rule, Kind: "rule"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteRevealRule(ctx, rule) })
	reveal := func(scan, path string, at time.Time) {
		t.Helper()
		if err := s.RecordRevealReport(ctx, proto.RevealReport{ScanID: scan, RuleID: rule, AgentID: agent, FilesMatched: 1,
			Matches: []proto.RevealMatch{{Path: path, PatternID: "p", Count: 1}}}, at); err != nil {
			t.Fatal(err)
		}
	}
	state := func() (scan, path string) {
		t.Helper()
		if err := s.pool.QueryRow(ctx, `SELECT r.scan_id, (SELECT string_agg(path, ',') FROM reveal_matches m WHERE m.rule_id = r.rule_id)
			FROM reveal_scans r WHERE rule_id = $1`, rule).Scan(&scan, &path); err != nil {
			t.Fatal(err)
		}
		return scan, path
	}
	dispatched := func(scan string) {
		t.Helper()
		if err := s.MarkRevealDispatched(ctx, rule, agent, scan, ""); err != nil {
			t.Fatal(err)
		}
	}
	running := func(want bool) {
		t.Helper()
		scans, err := s.ListRevealScans(ctx, rule)
		if err != nil || len(scans) != 1 || (scans[0].FinishedAt == nil) != want {
			t.Errorf("running = %v expected: %+v %v", want, scans, err)
		}
	}
	// The report of a scan sent before keeps its findings, while the scan
	// sent since goes on running.
	dispatched("scan-0")
	dispatched("scan-2")
	reveal("scan-0", "/early", older.Add(-time.Minute))
	if scan, path := state(); scan != "scan-2" || path != "/early" {
		t.Errorf("the report of the scan before: %s %s", scan, path)
	}
	running(true)
	reveal("scan-2", "/new", newer)
	running(false)
	reveal("scan-1", "/old", older)
	if scan, path := state(); scan != "scan-2" || path != "/new" {
		t.Errorf("a late report replaced a newer one: %s %s", scan, path)
	}
	reveal("scan-3", "/server", time.Time{}) // the server's own outcome always applies
	if scan, _ := state(); scan != "scan-3" {
		t.Errorf("the server's own outcome was refused: %s", scan)
	}

	sbom := func(name string, at time.Time) {
		t.Helper()
		if err := s.ReplaceAgentSBOM(ctx, SBOMScan{AgentID: agent, ScannedAt: at, StreamAt: at},
			[]SBOMComponentRow{{Ecosystem: "npm", Name: name, Version: "1", Path: "/a", Kind: "library"}}); err != nil {
			t.Fatal(err)
		}
	}
	sbom("new-"+agent, newer)
	sbom("old-"+agent, older)
	rows, err := s.ListAgentSBOM(ctx, agent)
	if err != nil || len(rows) != 1 || rows[0].Name != "new-"+agent {
		t.Errorf("a late SBOM replaced a newer one: %+v %v", rows, err)
	}
}
