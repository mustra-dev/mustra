package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// brokerFixture is newMCPFixture talking to a real broker, with a second
// connection standing in for the agent.
func brokerFixture(t *testing.T) (*mcpFixture, *nats.Conn) {
	t.Helper()
	f := newMCPFixture(t)
	bin, port := natsServerBinary(t), freePort(t)
	cmd := exec.Command(bin, "-a", "127.0.0.1", "-p", fmt.Sprint(port), "-js", "-sd", filepath.Join(t.TempDir(), "js"))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	dial := func() *nats.Conn {
		var err error
		for i := 0; i < 100; i++ {
			var nc *nats.Conn
			if nc, err = nats.Connect(fmt.Sprintf("nats://127.0.0.1:%d", port)); err == nil {
				t.Cleanup(nc.Close)
				return nc
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatal(err)
		return nil
	}
	f.s.nc = dial()
	return f, dial()
}

// answerAfter subscribes the agent once it is back, and counts what it gets.
func answerAfter(t *testing.T, nc *nats.Conn, agentID string, away time.Duration) *atomic.Int64 {
	t.Helper()
	var got atomic.Int64
	timer := time.AfterFunc(away, func() {
		_, _ = nc.Subscribe(bnats.Cmd(agentID), func(m *nats.Msg) {
			got.Add(1)
			raw, _ := json.Marshal(proto.AgentCommandResult{OK: true, Output: "started"})
			_ = m.Respond(raw)
		})
		_ = nc.Flush()
	})
	t.Cleanup(func() { timer.Stop() })
	return &got
}

// An agent renews its credentials about every hour and is away for a moment.
// What is sent to it then arrives once it is back, and only once.
func TestACommandReachesAnAgentThatIsReconnecting(t *testing.T) {
	f, agent := brokerFixture(t)
	target := store.AgentRecord{AgentID: f.agent, Hostname: f.host, OS: "linux", AgentVersion: "1.38.0"}

	got := answerAfter(t, agent, f.agent, 1500*time.Millisecond)
	if out := f.s.updateAgent(f.ctx, target); !out.Started {
		t.Errorf("the update did not start: %q", out.Detail)
	}
	time.Sleep(time.Second)
	if n := got.Load(); n != 1 {
		t.Errorf("the agent received the command %d times, want once", n)
	}
}

func TestAPatchJobReachesAnAgentThatIsReconnecting(t *testing.T) {
	f, agent := brokerFixture(t)
	target := store.AgentRecord{AgentID: f.agent, Hostname: f.host, OS: "linux", AgentVersion: "1.38.0"}
	action := store.AgentAction{ID: idgen.New("act-"), RunID: idgen.New("run-"), AgentID: f.agent, Kind: "patch_apply", Summary: "patch", RequestedBy: "t"}
	if err := f.st.StartAgentAction(f.ctx, action); err != nil {
		t.Fatal(err)
	}
	got := answerAfter(t, agent, f.agent, 1500*time.Millisecond)
	if ok, why := f.s.dispatchPatchApply(f.ctx, target, action.RunID, action.ID, patchRestart{}, nil); !ok {
		t.Errorf("the patch job did not start: %s", why)
	}
	if n := got.Load(); n != 1 {
		t.Errorf("the agent received the job %d times, want once", n)
	}
}

// An endpoint that stays away is reported as "nothing was started", and one
// that is known to be off is not waited for.
func TestACommandToAnAgentThatStaysAway(t *testing.T) {
	f, _ := brokerFixture(t)
	target := store.AgentRecord{AgentID: f.agent, Hostname: f.host, OS: "linux", AgentVersion: "1.38.0"}
	if out := f.s.updateAgent(f.ctx, target); out.Started || !strings.Contains(out.Detail, "not started") {
		t.Errorf("an absent agent: %+v", out)
	}
	if err := f.st.RecordHeartbeat(f.ctx, f.agent, time.Now().Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.s.live.setAgent(time.Minute, time.Hour, "")
	start := time.Now()
	target.AgentID = "agt-never-registered"
	if out := f.s.updateAgent(f.ctx, target); out.Started {
		t.Errorf("an unknown agent: %+v", out)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("waited %s for an endpoint that is off", d)
	}
}

// A timeout does not prove that the command was not received, so it is never
// sent again: a command must not run twice.
func TestACommandThatGotNoAnswerIsNotSentAgain(t *testing.T) {
	for name, fault := range map[string]error{"timeout": context.DeadlineExceeded, "nats timeout": nats.ErrTimeout, "connection lost": nats.ErrConnectionClosed} {
		sent := 0
		s := &Server{agentRequest: func(context.Context, string, []byte) ([]byte, error) { sent++; return nil, fault }}
		out := s.updateAgent(context.Background(), store.AgentRecord{AgentID: "agt-x"})
		if sent != 1 || out.Started {
			t.Errorf("%s: sent %d times, %+v", name, sent, out)
		}
		if name != "connection lost" && !strings.Contains(out.Detail, "may still have received") {
			t.Errorf("%s: the operator is told %q", name, out.Detail)
		}
	}
}
