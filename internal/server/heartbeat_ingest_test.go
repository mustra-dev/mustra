package server

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func publishHeartbeat(t *testing.T, s *Server, subjectAgent, bodyAgent string, at time.Time) {
	t.Helper()
	raw, _ := json.Marshal(proto.Heartbeat{AgentID: bodyAgent, Timestamp: at})
	if _, err := s.js.Publish(context.Background(), bnats.AgentHeartbeat(subjectAgent), raw); err != nil {
		t.Fatal(err)
	}
}

func heartbeatInfo(t *testing.T, s *Server) *jetstream.ConsumerInfo {
	t.Helper()
	cons, err := s.js.Consumer(context.Background(), bnats.AgentStreamName, "server-heartbeat")
	if err != nil {
		t.Fatal(err)
	}
	info, err := cons.Info(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func agentRecords(t *testing.T, st *store.Store) map[string]store.AgentRecord {
	t.Helper()
	list, err := st.ListAgents(context.Background(), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]store.AgentRecord{}
	for _, a := range list {
		out[a.AgentID] = a
	}
	return out
}

// Every agent heard from is online within the batch interval, the console
// is told, a late heartbeat changes nothing, and what can never be recorded
// is dropped without holding up the rest.
func TestHeartbeatsAreRecordedTogether(t *testing.T) {
	s, ids := sensorIngestFixture(t, 40)
	updates := s.agentHub.Subscribe()
	defer s.agentHub.Unsubscribe(updates)
	now := time.Now().UTC().Truncate(time.Microsecond)
	h, err := s.consumeHeartbeats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Stop()
	for _, id := range ids {
		publishHeartbeat(t, s, id, id, now)
		publishHeartbeat(t, s, id, id, now.Add(-15*time.Second)) // out of order
	}
	publishHeartbeat(t, s, ids[0], ids[1], now.Add(time.Second)) // names another agent
	publishHeartbeat(t, s, ids[0], ids[0], time.Time{})
	publishHeartbeat(t, s, "agt-expired", "agt-expired", now)
	if _, err := s.js.Publish(context.Background(), bnats.AgentHeartbeat(ids[0]), []byte("{")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	eventually(t, "every heartbeat to be answered", func() bool {
		info := heartbeatInfo(t, s)
		// Two each, and the four that are dropped.
		return info.Delivered.Consumer == uint64(2*len(ids)+4) && info.NumAckPending == 0
	})
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("took %v; an endpoint is offline after 30s", d)
	}
	for id, a := range agentRecords(t, s.store) {
		for _, want := range ids {
			if id == want && (a.LastHeartbeat == nil || !a.LastHeartbeat.Equal(now) || !a.Online) {
				t.Errorf("%s: last heartbeat %v online %v, want %v", id, a.LastHeartbeat, a.Online, now)
			}
		}
	}
	select {
	case <-updates:
	case <-time.After(5 * time.Second):
		t.Error("the console was not told")
	}
	if info := heartbeatInfo(t, s); info.NumRedelivered != 0 {
		t.Errorf("%d heartbeats delivered again", info.NumRedelivered)
	}
}

// A server told to stop writes what it has taken before it returns.
func TestStoppingServerFlushesHeartbeats(t *testing.T) {
	s, ids := sensorIngestFixture(t, 30)
	now := time.Now().UTC().Truncate(time.Microsecond)
	ctx, stop := context.WithCancel(context.Background())
	h, err := s.consumeHeartbeats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		publishHeartbeat(t, s, id, id, now)
	}
	// Not NumPending: it can read 0 before the consumer has noticed the
	// newest messages. And the broker counts a message as delivered before it
	// is on its way: one that has not arrived is delivered again later.
	eventually(t, "the heartbeats to be taken", func() bool {
		info := heartbeatInfo(t, s)
		h.mu.Lock()
		defer h.mu.Unlock()
		return info.Delivered.Consumer == uint64(len(ids)) && info.NumAckPending == h.batch.n
	})
	stop()
	h.Stop()
	if n := heartbeatInfo(t, s).NumAckPending; n != 0 {
		t.Errorf("%d heartbeats taken and left unanswered", n)
	}
	records := agentRecords(t, s.store)
	for _, id := range ids {
		if at := records[id].LastHeartbeat; at == nil || !at.Equal(now) {
			t.Errorf("%s: last heartbeat %v, want %v", id, at, now)
		}
	}
}

// Heartbeats that could not be written are not acknowledged: they are
// delivered again and recorded once the database is back.
func TestFailedHeartbeatBatchIsRetried(t *testing.T) {
	s, ids := sensorIngestFixture(t, 5)
	good := s.store
	broken, err := store.Open(context.Background(), testDeployDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	broken.Close()
	s.store = broken
	now := time.Now().UTC().Truncate(time.Microsecond)
	first, err := s.consumeHeartbeats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range ids {
		publishHeartbeat(t, s, id, id, now)
	}
	eventually(t, "a failed write", func() bool { return heartbeatInfo(t, s).NumRedelivered > 0 })
	first.Stop()
	if n := heartbeatInfo(t, s).NumAckPending; n != len(ids) {
		t.Errorf("%d heartbeats waiting for an answer, want all %d", n, len(ids))
	}
	s.store = good
	second, err := s.consumeHeartbeats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Stop()
	eventually(t, "the heartbeats to be recorded", func() bool {
		records := agentRecords(t, good)
		for _, id := range ids {
			if at := records[id].LastHeartbeat; at == nil || !at.Equal(now) {
				return false
			}
		}
		return true
	})
}

// One value the database refuses costs its own agent a heartbeat, not the
// batch it was in.
func TestUnstorableHeartbeatDoesNotFailItsBatch(t *testing.T) {
	s, st, agent := threatRemediationFixture(t, "1.8.0")
	now := time.Now().UTC().Truncate(time.Microsecond)
	h := newHeartbeatIngest(s)
	n := h.write(context.Background(), &heartbeatBatch{
		at: map[string]time.Time{agent: now, "agt-\x00" + idgen.New(""): now}, msgs: map[string][]jetstream.Msg{}, n: 2})
	if n != 1 {
		t.Errorf("%d agents recorded, want 1", n)
	}
	if at := agentRecords(t, st)[agent].LastHeartbeat; at == nil || !at.Equal(now) {
		t.Errorf("last heartbeat %v, want %v", at, now)
	}
}

func testDeployDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to a disposable Postgres database")
	}
	return dsn
}
