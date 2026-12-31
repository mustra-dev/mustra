//go:build !windows

package agent

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

func laneAgent(t *testing.T) (*Agent, *gonats.Conn) {
	t.Helper()
	url := natsServerForTest(t)
	connect := func() *gonats.Conn {
		nc, err := gonats.Connect(url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(nc.Close)
		return nc
	}
	dir := t.TempDir()
	store, err := OpenStore(filepath.Join(dir, "agent.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	a := &Agent{agentID: "agt-lane", logger: slog.New(slog.DiscardHandler), store: store, nc: connect(),
		cfg: Config{DataDir: filepath.Join(dir, "agent.db")}, info: proto.AgentInfo{OS: runtime.GOOS, Site: "default"}}
	js, err := bnats.JetStream(a.nc)
	if err != nil {
		t.Fatal(err)
	}
	a.pub = newDurablePublisher(a.nc, js, store, a.logger)
	return a, connect()
}

func sendCommand(t *testing.T, nc *gonats.Conn, cmd proto.AgentCommand, wait time.Duration) (proto.AgentCommandResult, error) {
	t.Helper()
	raw, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := nc.Request(bnats.Cmd("agt-lane"), raw, wait)
	if err != nil {
		return proto.AgentCommandResult{}, err
	}
	var res proto.AgentCommandResult
	if err := json.Unmarshal(msg.Data, &res); err != nil {
		t.Fatal(err)
	}
	return res, nil
}

// The server waits 15 seconds for the answer to a kill or a quarantine. A
// package command may run for an hour, and they used to wait behind it: the
// console said the endpoint did not answer, and it was isolated an hour later.
func TestUrgentCommandsDoNotWaitForAPackage(t *testing.T) {
	a, nc := laneAgent(t)
	sub, err := a.subscribeCommands(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()
	_ = a.nc.Flush()

	started := filepath.Join(t.TempDir(), "started")
	order := filepath.Join(t.TempDir(), "order")
	first := make(chan proto.AgentCommandResult, 1)
	go func() {
		res, _ := sendCommand(t, nc, proto.AgentCommand{Cmd: "run_software", Command: "touch '" + started + "'; sleep 4; echo one >> '" + order + "'"}, 20*time.Second)
		first <- res
	}()
	for i := 0; ; i++ {
		if _, err := os.Stat(started); err == nil {
			break
		}
		if i == 100 {
			t.Fatal("the package command did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	res, err := sendCommand(t, nc, proto.AgentCommand{Cmd: "kill_process", PID: 1, ProcessName: "init"}, 2*time.Second)
	if err != nil {
		t.Fatalf("a kill during a package command: %v", err)
	}
	if !strings.Contains(res.Error, "pid 1") {
		t.Errorf("kill answered %+v", res)
	}
	// Two that run operator code still take turns.
	if res, err := sendCommand(t, nc, proto.AgentCommand{Cmd: "run_software", Command: "echo two >> '" + order + "'"}, 20*time.Second); err != nil || !res.OK {
		t.Fatalf("second package command: %+v, %v", res, err)
	}
	if res := <-first; !res.OK {
		t.Fatalf("first package command: %+v", res)
	}
	if b, _ := os.ReadFile(order); string(b) != "one\ntwo\n" {
		t.Errorf("package commands ran as %q", b)
	}
}

// A deployment holds the lock a package command needs. The command is refused
// at once: waiting, it would run after the server had given up on it.
func TestAPackageCommandIsRefusedDuringADeployment(t *testing.T) {
	a, _ := laneAgent(t)
	if err := a.store.acceptDeploy(proto.DeployJob{ID: "act-1", AgentID: a.agentID, Packages: []proto.DeployPackagePlan{{PackageID: "app"}}}); err != nil {
		t.Fatal(err)
	}
	a.softwareMu.Lock()
	defer a.softwareMu.Unlock()
	answer := make(chan proto.AgentCommandResult, 1)
	raw, _ := json.Marshal(proto.AgentCommand{Cmd: "run_software", Command: "true"})
	go func() { answer <- a.handleCommand(t.Context(), raw, nil) }()
	select {
	case res := <-answer:
		if res.OK || !strings.Contains(res.Error, "deployment is active") {
			t.Errorf("answered %+v", res)
		}
	case <-time.After(2 * time.Second):
		t.Error("the command waits for the deployment")
	}
}

// An answer the broker does not carry was only logged, and the server took a
// package that had finished for one that never answered.
func TestAnAnswerTooLargeForTheBrokerIsCut(t *testing.T) {
	a, nc := laneAgent(t)
	sub, err := a.subscribeCommands(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()
	_ = a.nc.Flush()
	res, err := sendCommand(t, nc, proto.AgentCommand{Cmd: "run_software",
		Command: "echo first; head -c 3000000 /dev/zero | tr '\\0' '\\1'; echo; echo last; exit 3"}, 20*time.Second)
	if err != nil {
		t.Fatalf("a package with a lot of output: %v", err)
	}
	if res.OK || res.Error == "" || !strings.HasPrefix(res.Output, "first\n") || !strings.HasSuffix(res.Output, "last\n") {
		t.Errorf("answer: ok=%v error=%q output %d bytes", res.OK, res.Error, len(res.Output))
	}
}

// A search for updates holds its answer for up to 30 seconds. Other questions
// to the same endpoint must not wait for it.
func TestQueriesDoNotWaitForAPatchSearch(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("stands in for apt")
	}
	a, nc := laneAgent(t)
	bin := t.TempDir()
	for _, tool := range []string{"apt", "apt-get", "dnf"} {
		if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\nsleep 4\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	unsub, err := a.subscribeQueries(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer unsub()
	_ = a.nc.Flush()
	answers, err := nc.SubscribeSync(bnats.Result("*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, kind := range []proto.QueryKind{proto.QueryKindPatches, proto.QueryKindProcesses} {
		raw, _ := json.Marshal(proto.QueryEnvelope{QueryID: string(kind), Kind: kind})
		if err := nc.Publish(bnats.QAgent(a.agentID), raw); err != nil {
			t.Fatal(err)
		}
	}
	msg, err := answers.NextMsg(3 * time.Second)
	if err != nil {
		t.Fatalf("no answer while the search ran: %v", err)
	}
	var res proto.QueryResult
	if err := json.Unmarshal(msg.Data, &res); err != nil || res.QueryID != string(proto.QueryKindProcesses) {
		t.Errorf("first answer: %q %v", res.QueryID, err)
	}
	if _, err := answers.NextMsg(20 * time.Second); err != nil { // let the search end before the store closes
		t.Error(err)
	}
}

// A command that waits its turn for longer than the server waits for it was
// reported as unanswered. Run afterwards, it changed the endpoint without a
// record, or ran beside the one that was sent instead of it.
func TestACommandWhoseTurnComesTooLateIsNotRun(t *testing.T) {
	a, nc := laneAgent(t)
	sub, err := a.subscribeCommands(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Unsubscribe()
	_ = a.nc.Flush()
	dir := t.TempDir()
	touch := func(name string) string { return "touch '" + filepath.Join(dir, name) + "'" }
	exists := func(name string) bool { _, err := os.Stat(filepath.Join(dir, name)); return err == nil }

	send := func(cmd proto.AgentCommand) {
		raw, _ := json.Marshal(cmd)
		if err := nc.PublishRequest(bnats.Cmd("agt-lane"), nc.NewInbox(), raw); err != nil {
			t.Fatal(err)
		}
	}
	send(proto.AgentCommand{Cmd: "run_software", Command: "sleep 2", WaitSeconds: 60})
	send(proto.AgentCommand{Cmd: "run_software", Command: touch("late"), WaitSeconds: 1})
	send(proto.AgentCommand{Cmd: "run_software", Command: touch("patient"), WaitSeconds: 60})
	// An older server does not say how long it waits.
	if res, err := sendCommand(t, nc, proto.AgentCommand{Cmd: "run_software", Command: touch("unlimited")}, 20*time.Second); err != nil || !res.OK {
		t.Fatalf("%+v, %v", res, err)
	}
	if exists("late") {
		t.Error("a command ran after the server had given up on it")
	}
	if !exists("patient") || !exists("unlimited") {
		t.Error("a command that was still waited for did not run")
	}
}
