package server

import (
	"context"
	"encoding/json"
	"errors"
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
	"github.com/mustra-dev/mustra/internal/server/auth"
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

// revealOnce runs a rule on the endpoint and returns why it did not start.
func revealOnce(t *testing.T, f *mcpFixture) string {
	t.Helper()
	rule := store.RevealRule{ID: idgen.New("rvl-"), Name: "n", Kind: "rule", Enabled: true, IntervalHours: 24,
		PatternIDs: []string{"email"}, Roots: map[string][]string{"linux": {"/srv"}}, CreatedBy: f.requester.Username}
	if err := f.st.UpsertRevealRule(f.ctx, rule); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteRevealRule(context.Background(), rule.ID) })
	if _, _, err := f.s.dispatchRevealRule(auth.WithUser(f.ctx, f.requester), rule, map[string]bool{f.agent: true}, true, false); err != nil {
		t.Fatal(err)
	}
	scans, err := f.st.ListRevealScans(f.ctx, rule.ID)
	if err != nil || len(scans) != 1 {
		t.Fatal(scans, err)
	}
	return scans[0].Error
}

// Every command an operator or a timer sends once has to survive the moment
// an agent is away, and reach it only once.
func TestSingleCommandsReachAnAgentThatIsReconnecting(t *testing.T) {
	f, agent := brokerFixture(t)
	target := store.AgentRecord{AgentID: f.agent, Hostname: f.host, OS: "linux"}
	refused := func(res proto.AgentCommandResult, err error) error { return err }
	for name, send := range map[string]func() error{
		"notice": func() error {
			run := idgen.New("run-")
			f.s.deliverEUN(f.ctx, store.EUNMessage{Kind: "info", Title: "t", Body: "b"}, []store.AgentRecord{target}, run, "t")
			return nil
		},
		"survey": func() error {
			sv := store.Survey{ID: idgen.New("sv-"), Name: "n", Title: "t"}
			f.s.deliverSurvey(f.ctx, sv, []store.AgentRecord{target}, idgen.New("run-"), "t")
			return nil
		},
		"certificate": func() error {
			return refused(f.s.agentCertCommand(f.ctx, f.agent, "cert_csr", proto.CertJob{}, 5*time.Second))
		},
		"app credential": func() error {
			return refused(f.s.agentSecretWrite(f.ctx, f.agent, proto.SecretWriteJob{}))
		},
		"account": func() error {
			_, err := f.s.createJITAccount(f.ctx, target, "ssh", "rs-1", "u", time.Now().Add(time.Hour))
			return err
		},
		"account removal": func() error {
			_, err := f.s.requestJITRemove(f.ctx, f.agent, "u")
			return err
		},
		"watch set": func() error { return f.s.pushWatch(f.ctx, target, proto.WatchConfig{}) },
		"profile":   func() error { return f.s.pushProfile(f.ctx, target, &store.ClientProfile{Name: "p"}) },
		"network boot": func() error {
			return refused(f.s.sendNetBoot(f.ctx, f.agent, proto.NetBootJob{}, "run-1", "act-1"))
		},
		"network survey": func() error {
			online := target
			online.Online = true
			if status, detail := f.s.sendNetSurvey(f.ctx, online, store.NetworkSurvey{}, store.NetworkSurveyRun{ID: "nsr-1"}, nil); status != "running" {
				return errors.New(status + ": " + detail)
			}
			return nil
		},
		"network survey cancel": func() error {
			if v := f.s.cancelNetSurveyRun(f.ctx, store.NetworkSurveyRun{ID: "nsr-1", AgentID: f.agent}, "t"); v.Status != "stopping" {
				return errors.New(v.Status + ": " + v.Detail)
			}
			return nil
		},
		"reveal scan": func() error {
			if got := revealOnce(t, f); got != "" {
				return errors.New(got)
			}
			return nil
		},
		"SBOM scan": func() error {
			if why := f.s.startSBOMScan(f.ctx, target); why != "" {
				return errors.New(why)
			}
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			var got atomic.Int64
			var sub *nats.Subscription
			timer := time.AfterFunc(1200*time.Millisecond, func() {
				sub, _ = agent.Subscribe(bnats.Cmd(f.agent), func(m *nats.Msg) {
					got.Add(1)
					_ = m.Respond([]byte(`{"ok":true}`))
				})
				_ = agent.Flush()
			})
			err := send()
			if timer.Stop() || err != nil || got.Load() != 1 {
				t.Errorf("sent to an agent that was away for a moment: %v, received %d times", err, got.Load())
				return
			}
			_ = sub.Unsubscribe()
			_ = agent.Flush()
		})
	}
}

// A notice that was not delivered says whether it may have been.
func TestAnUndeliveredNoticeSaysWhatHappened(t *testing.T) {
	f := newMCPFixture(t)
	for want, fault := range map[string]error{"may still have received": context.DeadlineExceeded, "nothing was started": nats.ErrNoResponders} {
		f.s.agentRequest = func(context.Context, string, []byte) ([]byte, error) { return nil, fault }
		status := "failed"
		if errors.Is(fault, context.DeadlineExceeded) {
			status = "no_response"
		}
		run := idgen.New("run-")
		f.s.live.setAgent(time.Nanosecond, time.Nanosecond, "")
		f.s.deliverEUN(f.ctx, store.EUNMessage{Kind: "info", Title: "t"}, []store.AgentRecord{{AgentID: f.agent}}, run, "t")
		acts, err := f.st.ActionsForRun(f.ctx, run)
		if err != nil || len(acts) != 1 || acts[0].Status != status || !strings.Contains(acts[0].Detail, want) {
			t.Errorf("%v: %+v %v, want %q", fault, acts, err, want)
		}
	}
}

// A command that may have arrived is not reported as one that did not, and
// the broker's own words are not shown to an operator.
func TestAScanThatGotNoAnswerSaysWhatHappened(t *testing.T) {
	f := newMCPFixture(t)
	wait := agentReconnectWait
	agentReconnectWait = 0
	t.Cleanup(func() { agentReconnectWait = wait })
	online := store.AgentRecord{AgentID: f.agent, Hostname: f.host, Online: true}
	for want, fault := range map[string]error{"may still have received": context.DeadlineExceeded, "nothing was started": nats.ErrNoResponders} {
		f.s.agentRequest = func(context.Context, string, []byte) ([]byte, error) { return nil, fault }
		_, survey := f.s.sendNetSurvey(f.ctx, online, store.NetworkSurvey{}, store.NetworkSurveyRun{ID: "nsr-1"}, nil)
		_, boot := f.s.sendNetBoot(f.ctx, f.agent, proto.NetBootJob{}, "run-1", "act-1")
		for what, got := range map[string]string{"survey": survey, "network boot": fmt.Sprint(boot), "reveal": revealOnce(t, f), "SBOM": f.s.startSBOMScan(f.ctx, online)} {
			if !strings.Contains(got, want) || strings.Contains(got, "nats:") {
				t.Errorf("%s after %v: %q, want %q", what, fault, got, want)
			}
		}
	}
}
