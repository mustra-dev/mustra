package agent

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/proto"
)

// stopSoon is a context that ends while the command under test sleeps, as
// the agent's own does when it is updated or restarted.
func stopSoon(t *testing.T) context.Context {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the commands are for /bin/sh")
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	t.Cleanup(cancel)
	return ctx
}

// The server replaces all of a policy's results with the answer, so half of
// them would remove the rest.
func TestAComplianceRunCutShortByTheAgentStoppingIsNoAnswer(t *testing.T) {
	a := New(Config{DataDir: filepath.Join(t.TempDir(), "a.db"), Logger: slog.New(slog.DiscardHandler)})
	res := a.handleCommand(stopSoon(t), commandOf(t, proto.AgentCommand{Cmd: "run_compliance", Checks: []proto.ComplianceCheck{
		{ID: "1", Rules: []string{"f:/etc"}}, {ID: "2", Rules: []string{"c:sleep 5 -> r:x"}}, {ID: "3", Rules: []string{"c:echo x -> r:x"}},
	}}), nil)
	if res.OK || res.Error == "" {
		t.Errorf("answered %+v", res)
	}
}

// Three failures and mustra gives up on a setting, so a fix that the agent
// itself cut off must not count as one.
func TestAFixCutShortByTheAgentStoppingHasNotFailed(t *testing.T) {
	ran := filepath.Join(t.TempDir(), "ran")
	fix := func(cmd string) proto.EnforceSetting {
		return proto.EnforceSetting{ID: cmd, Enforce: true, Rules: []string{"f:" + ran}, RemediateLinux: cmd, RemediateDarwin: cmd}
	}
	if remediationFor(fix("x")) == "" {
		t.Skip("no fixes on this platform")
	}
	got := runEnforce(stopSoon(t), &proto.EnforcePolicySpec{Settings: []proto.EnforceSetting{fix("sleep 5"), fix("touch " + ran)}})
	if len(got) != 1 || got[0].State != "drifted" {
		t.Errorf("reported %+v, want the first one as drifted and nothing about the second", got)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("a fix was started while the agent was stopping")
	}
	// One that really fails still counts.
	if got := runEnforce(context.Background(), &proto.EnforcePolicySpec{Settings: []proto.EnforceSetting{fix("exit 3")}}); got[0].State != "failed" {
		t.Errorf("a failing fix: %+v", got)
	}
}

func TestASensorCutShortByTheAgentStoppingPublishesNothing(t *testing.T) {
	a := New(Config{DataDir: filepath.Join(t.TempDir(), "a.db"), Logger: slog.New(slog.DiscardHandler)})
	st := openTestStore(t)
	a.agentID, a.store = "agt-x", st
	a.pub = newDurablePublisher(&gonats.Conn{}, nil, st, a.logger) // never connected: reports are buffered
	pending := func() int {
		n, err := st.Pending()
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	def := proto.CustomSensorDef{Name: "s", Sensor: "custom:s", Command: "sleep 5"}
	a.collectCustomSensor(stopSoon(t), def)
	if n := pending(); n != 0 {
		t.Errorf("%d reports buffered", n)
	}
	def.Command = "echo ok"
	a.collectCustomSensor(context.Background(), def)
	if n := pending(); n != 1 {
		t.Errorf("%d reports buffered for a sensor that ran, want 1", n)
	}
}
