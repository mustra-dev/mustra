package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// sensorIngestFixture is a server on a real broker of its own
// ($MUSTRA_TEST_NATS_SERVER or nats-server on PATH) and a real database.
func sensorIngestFixture(tb testing.TB, agents int) (*Server, []string) {
	tb.Helper()
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		tb.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	bin := os.Getenv("MUSTRA_TEST_NATS_SERVER")
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("nats-server"); err != nil {
			tb.Skip("no nats-server (set MUSTRA_TEST_NATS_SERVER)")
		}
	}
	ctx := context.Background()
	st, err := store.Open(ctx, dsn)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(st.Close)
	port := freePort(tb)
	cmd := exec.Command(bin, "-js", "-sd", tb.TempDir(), "-a", "127.0.0.1", "-p", fmt.Sprint(port))
	if err := cmd.Start(); err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	var nc *nats.Conn
	for range 50 {
		if nc, err = nats.Connect(fmt.Sprintf("nats://127.0.0.1:%d", port)); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(nc.Close)
	if _, err := bnats.EnsureAgentStream(ctx, nc, time.Hour); err != nil {
		tb.Fatal(err)
	}
	js, err := bnats.JetStream(nc, jetstream.WithDefaultTimeout(bnats.APITimeout))
	if err != nil {
		tb.Fatal(err)
	}
	s := &Server{logger: slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})),
		store: st, nc: nc, js: js, live: &liveConfig{}, syslog: &syslogSink{}, agentHub: newHub()}
	s.live.setAgent(time.Hour, 0, "")
	ids := make([]string, agents)
	for i := range ids {
		ids[i] = idgen.New("agt-")
		if err := st.UpsertOnRegister(ctx, ids[i], proto.AgentInfo{Hostname: "ingest-" + ids[i], OS: "linux", Arch: "amd64", Version: "1"}); err != nil {
			tb.Fatal(err)
		}
	}
	tb.Cleanup(func() {
		for _, id := range ids {
			_ = st.DeleteAgent(context.Background(), id)
		}
	})
	return s, ids
}

func publishSnapshot(tb testing.TB, s *Server, agent string, kind proto.SensorKind, data any) {
	tb.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		tb.Fatal(err)
	}
	msg, err := json.Marshal(proto.SensorSnapshot{AgentID: agent, Sensor: kind, Timestamp: time.Now().UTC(), Data: raw})
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := s.js.PublishAsync(bnats.AgentSensor(agent, string(kind)), msg); err != nil {
		tb.Fatal(err)
	}
}

func waitSensorsDrained(tb testing.TB, s *Server, limit time.Duration) {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	cons, err := s.js.Consumer(ctx, bnats.AgentStreamName, "server-sensors")
	if err != nil {
		tb.Fatal(err)
	}
	for {
		info, err := cons.Info(ctx)
		if err != nil {
			tb.Fatal(err)
		}
		if info.NumPending == 0 && info.NumAckPending == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A server stopped in the middle of a backlog, and the one after it, leave
// every agent with its last snapshot and exactly the changes it reported.
func TestSensorIngestAcrossARestart(t *testing.T) {
	const agents, versions = 12, 30
	s, ids := sensorIngestFixture(t, agents)
	for v := range versions {
		for _, id := range ids {
			publishSnapshot(t, s, id, proto.SensorIntegrity, []proto.IntegrityFile{{Path: "/etc/app.conf", Hash: fmt.Sprintf("%064d", v), Mode: "0644"}})
			publishSnapshot(t, s, id, proto.SensorUsers, []proto.LoggedInUser{{User: fmt.Sprintf("user-%d", v)}})
		}
	}
	<-s.js.PublishAsyncComplete()

	ctx, stop := context.WithCancel(context.Background())
	first, err := s.consumeSensors(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cons, err := s.js.Consumer(ctx, bnats.AgentStreamName, "server-sensors")
	if err != nil {
		t.Fatal(err)
	}
	left := func() int {
		info, err := cons.Info(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return int(info.NumPending) + info.NumAckPending
	}
	const total = agents * versions * 2
	eventually(t, "a third of the backlog", func() bool { return left() < total*2/3 })
	stop()
	first.Stop()
	if n := left(); n == 0 {
		t.Log("the first server finished the backlog; the restart was not exercised")
	} else {
		t.Logf("stopped with %d of %d left", n, total)
	}
	second, err := s.consumeSensors(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Stop()
	// Well inside the ack wait: what the first server held was handed back.
	waitSensorsDrained(t, s, sensorAckWait/2)

	changes := map[string][]string{}
	list, err := s.store.ListIntegrityChanges(context.Background(), 100000)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range list {
		changes[c.AgentID] = append(changes[c.AgentID], c.Was+">"+c.Now)
	}
	for _, id := range ids {
		var users []proto.LoggedInUser
		rec, err := s.store.GetSensorData(context.Background(), id, string(proto.SensorUsers))
		if err != nil || rec == nil || json.Unmarshal(rec.Data, &users) != nil || len(users) != 1 || users[0].User != fmt.Sprintf("user-%d", versions-1) {
			t.Errorf("%s holds %+v (%v), want the last snapshot", id, users, err)
		}
		seen := map[string]bool{}
		for _, c := range changes[id] {
			seen[c] = true
		}
		for v := 1; v < versions; v++ {
			if !seen[fmt.Sprintf("%064d>%064d", v-1, v)] {
				t.Errorf("%s: change %d is missing", id, v)
			}
		}
		if len(changes[id]) != versions-1 {
			t.Errorf("%s has %d changes, want %d", id, len(changes[id]), versions-1)
		}
	}
}

// A snapshot of integrity that arrives after a newer one is not diffed.
func TestLateIntegritySnapshotReportsNoChange(t *testing.T) {
	s := openIntegrityTestServer(t)
	ctx := context.Background()
	agent := idgen.New("agt-late-")
	if err := s.store.RecordFacts(ctx, proto.Facts{AgentID: agent, Hostname: "late-01", OS: "linux", Arch: "amd64"}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.store.DeleteAgent(ctx, agent) })
	at := time.Now().Add(-time.Hour)
	ingest := func(mode string, at time.Time) {
		t.Helper()
		raw, _ := json.Marshal([]proto.IntegrityFile{{Path: "/etc/app.conf", Mode: mode}})
		if err := s.recordSnapshot(ctx, proto.SensorSnapshot{AgentID: agent, Sensor: proto.SensorIntegrity, Timestamp: at, Data: raw}, at); err != nil {
			t.Fatal(err)
		}
	}
	ingest("0644", at)
	ingest("0600", at.Add(2*time.Second))
	ingest("0644", at.Add(time.Second))
	list, err := s.store.ListIntegrityChanges(ctx, 1000)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range list {
		if c.AgentID == agent {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d changes recorded, want the one real one", n)
	}
}

// BenchmarkSensorIngest drains a backlog shaped like a fleet's first minute:
// every agent's fifteen sensors, at typical Linux-server sizes. b.N is the
// number of snapshots, so give it one:
//
//	MUSTRA_TEST_DEPLOY_DSN=… MUSTRA_TEST_NATS_SERVER=… \
//	go test ./internal/server -run '^$' -bench SensorIngest -benchtime 7500x -count 3
func BenchmarkSensorIngest(b *testing.B) {
	kinds := benchSnapshots()
	s, ids := sensorIngestFixture(b, (b.N+len(kinds)-1)/len(kinds))
	for i := range b.N {
		k := kinds[i/len(ids)]
		publishSnapshot(b, s, ids[i%len(ids)], k.kind, k.data)
	}
	<-s.js.PublishAsyncComplete()
	b.ResetTimer()
	c, err := s.consumeSensors(context.Background())
	if err != nil {
		b.Fatal(err)
	}
	waitSensorsDrained(b, s, 10*time.Minute)
	b.StopTimer()
	c.Stop()
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "snapshots/s")
}

type benchSnapshot struct {
	kind proto.SensorKind
	data any
}

func benchSnapshots() []benchSnapshot {
	var procs []proto.ProcessInfo
	var services []proto.ServiceInfo
	var apps []proto.InstalledApp
	var patches []proto.PatchInfo
	var files []proto.IntegrityFile
	for i := range 200 {
		procs = append(procs, proto.ProcessInfo{PID: int32(i), Name: fmt.Sprintf("worker-%d", i), Username: "www-data", Cmdline: fmt.Sprintf("/usr/lib/app/worker --id %d --config /etc/app/worker.conf", i), CPUPercent: 0.1})
		services = append(services, proto.ServiceInfo{Name: fmt.Sprintf("unit-%d.service", i), DisplayName: "A systemd unit", Status: "running", StartType: "enabled"})
		files = append(files, proto.IntegrityFile{Path: fmt.Sprintf("/etc/conf.d/%d.conf", i), Hash: fmt.Sprintf("%064d", i), Mode: "0644", Owner: "root", Group: "root", Modified: "2026-01-01T00:00:00Z"})
	}
	for i := range 800 {
		apps = append(apps, proto.InstalledApp{Name: fmt.Sprintf("package-%d", i), Version: "1.2.3-4ubuntu5", Publisher: "Ubuntu Developers", InstallDate: "2026-01-01"})
	}
	for i := range 24 {
		patches = append(patches, proto.PatchInfo{Name: fmt.Sprintf("package-%d", i*7), CurrentVersion: "1.2.3-4ubuntu5", NewVersion: "1.2.3-4ubuntu6"})
	}
	return []benchSnapshot{
		{proto.SensorProcesses, procs}, {proto.SensorServices, services}, {proto.SensorInstalledApps, apps},
		{proto.SensorPatches, patches}, {proto.SensorIntegrity, files},
		{proto.SensorPatchStatus, proto.PatchStatus{OK: true, CheckedAt: time.Now()}},
		{proto.SensorDisks, []proto.DiskInfo{{}, {}}}, {proto.SensorNetwork, []proto.NetworkInterfaceInfo{{}, {}}},
		{proto.SensorUsers, []proto.LoggedInUser{{User: "admin"}}}, {proto.SensorHardware, []proto.HardwareInfo{{}}},
		{proto.SensorPrivileges, []proto.PrivilegeInfo{{}}}, {proto.SensorNeighbors, []proto.NeighborInfo{{}, {}, {}}},
		{proto.SensorCertificates, []proto.CertificateInfo{{}, {}}}, {proto.SensorPerformance, []proto.PerformanceInfo{{}}},
		{proto.SensorLocalAdmins, []proto.LocalAdmin{{}}},
	}
}
