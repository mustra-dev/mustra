package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
)

func TestWakeRunsSettle(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to disposable Postgres")
	}
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	woken, asleep := idgen.New("agt-"), idgen.New("agt-")
	for _, id := range []string{woken, asleep} {
		if err := s.UpsertOnRegister(ctx, id, proto.AgentInfo{Hostname: id, OS: "linux", Arch: "amd64", Site: "lab"}); err != nil {
			t.Fatal(err)
		}
	}
	sent := time.Now().Add(-time.Minute).UTC()
	deadline := sent.Add(30 * time.Second)
	run := WakeRun{ID: idgen.New("wake-"), RequestedBy: "alice", Source: "console", RelaysPerTarget: 2, WaitSeconds: 30, CreatedAt: sent}
	targets := []WakeTarget{
		{AgentID: woken, Hostname: "w", Status: WakeSent, MACs: []string{"aa:00:00:00:00:01"}, Subnets: []string{"192.0.2.0/24"},
			Relays: []WakeRelayUse{{AgentID: "agt-relay", Hostname: "r", Subnet: "192.0.2.0/24", Sent: 12}}, SentAt: &sent, Deadline: &deadline},
		{AgentID: asleep, Hostname: "a", Status: WakeSent, WakeReady: proto.WakeNotArmed, SentAt: &sent, Deadline: &deadline},
		{AgentID: "agt-unknown", Status: WakeNoRelay, Reason: "no network inventory"},
	}
	if err := s.CreateWakeRun(ctx, run, targets); err != nil {
		t.Fatal(err)
	}
	// One endpoint checks in after the packets went out.
	if _, err := s.pool.Exec(ctx, `UPDATE agents SET last_heartbeat = now() WHERE agent_id = $1`, woken); err != nil {
		t.Fatal(err)
	}
	if _, err := s.pool.Exec(ctx, `UPDATE agents SET last_heartbeat = $2 WHERE agent_id = $1`, asleep, sent.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SettleWakeTargets(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	got, ts, err := s.GetWakeRun(ctx, run.ID)
	if err != nil || got == nil {
		t.Fatalf("%v %v", got, err)
	}
	status := map[string]WakeTarget{}
	for _, tg := range ts {
		status[tg.AgentID] = tg
	}
	if status[asleep].WakeReady != proto.WakeNotArmed || status[woken].WakeReady != "" {
		t.Errorf("wake_ready = %q and %q", status[asleep].WakeReady, status[woken].WakeReady)
	}
	if status[woken].Status != WakeWoke || status[woken].WokeAt == nil || len(status[woken].Relays) != 1 || status[woken].Relays[0].Sent != 12 {
		t.Errorf("woken: %+v", status[woken])
	}
	if status[asleep].Status != WakeNotWoken || status[asleep].Reason == "" {
		t.Errorf("asleep: %+v", status[asleep])
	}
	if status["agt-unknown"].Status != WakeNoRelay {
		t.Errorf("unknown: %+v", status["agt-unknown"])
	}
	if got.Counts[WakeWoke] != 1 || got.Counts[WakeNotWoken] != 1 || got.Counts[WakeNoRelay] != 1 {
		t.Errorf("counts %+v", got.Counts)
	}
	runs, err := s.ListWakeRuns(ctx, asleep, 10)
	if err != nil || len(runs) != 1 || runs[0].ID != run.ID {
		t.Errorf("runs for endpoint: %+v %v", runs, err)
	}
	if err := s.PruneWakeRuns(ctx, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.GetWakeRun(ctx, run.ID); got != nil {
		t.Error("pruned run still there")
	}
}
