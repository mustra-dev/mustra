package server

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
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
