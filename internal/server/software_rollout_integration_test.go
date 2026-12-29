package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/server/vault"
	"github.com/mustra-dev/mustra/internal/store"
)

// commandBroker speaks just enough of the NATS protocol to stand in for the
// endpoints of a command package: it counts every command each one is sent
// and answers with that endpoint's result.
type commandBroker struct {
	addr string
	mu   sync.Mutex
	sent map[string][]proto.AgentCommand
	fail map[string]bool
	// mute endpoints take the command and never answer.
	mute map[string]bool
	// deployVersion is what every endpoint says it supports.
	deployVersion int
	// received is called with every command before it is answered.
	received func()
}

func newCommandBroker(t *testing.T) *commandBroker {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	b := &commandBroker{addr: l.Addr().String(), sent: map[string][]proto.AgentCommand{}, fail: map[string]bool{}, mute: map[string]bool{}}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go b.serve(c)
		}
	}()
	return b
}

func (b *commandBroker) serve(c net.Conn) {
	defer c.Close()
	fmt.Fprintf(c, "INFO {\"server_id\":\"t\",\"version\":\"2.10.0\",\"proto\":1,\"headers\":true,\"max_payload\":1048576}\r\n")
	in := bufio.NewReader(c)
	inbox := "" // the client multiplexes every reply on one subscription
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "PING":
			fmt.Fprint(c, "PONG\r\n")
		case "SUB":
			inbox = f[len(f)-1]
		case "PUB":
			n, _ := strconv.Atoi(f[len(f)-1])
			body := make([]byte, n+2)
			if _, err := io.ReadFull(in, body); err != nil {
				return
			}
			if len(f) != 4 {
				continue
			}
			agentID := strings.TrimPrefix(f[1], "beacon.cmd.")
			var cmd proto.AgentCommand
			_ = json.Unmarshal(body[:n], &cmd)
			b.mu.Lock()
			b.sent[agentID] = append(b.sent[agentID], cmd)
			fail, mute, received := b.fail[agentID], b.mute[agentID], b.received
			b.mu.Unlock()
			if received != nil {
				received()
			}
			if mute {
				continue
			}
			res := proto.AgentCommandResult{OK: !fail, Error: map[bool]string{true: "exit status 1"}[fail]}
			if cmd.Cmd == "deploy_capabilities" {
				res.DeployVersion = b.deployVersion
			}
			if cmd.Wake != nil && !fail {
				res.Wake = &proto.WakeResult{}
				for _, t := range cmd.Wake.Targets {
					res.Wake.Targets = append(res.Wake.Targets, proto.WakeTargetResult{MAC: t.MAC, Subnet: t.Subnet, Sent: 1})
				}
			}
			reply, _ := json.Marshal(res)
			fmt.Fprintf(c, "MSG %s %s %d\r\n%s\r\n", f[2], inbox, len(reply), reply)
		}
	}
}

// counts is how many commands each endpoint has been sent.
func (b *commandBroker) counts() map[string]int {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := map[string]int{}
	for id, cmds := range b.sent {
		out[id] = len(cmds)
	}
	return out
}

// payloads is every command sent, for looking for a parameter's value.
func (b *commandBroker) payloads() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	raw, _ := json.Marshal(b.sent)
	return string(raw)
}

type softwareRolloutFixture struct {
	t      *testing.T
	st     *store.Store
	ids    []string
	author *store.User
	broker *commandBroker
	vault  *vault.Vault
}

func newSoftwareRolloutFixture(t *testing.T) *softwareRolloutFixture {
	t.Helper()
	_, st, ids := rolloutFixture(t)
	v, err := vault.New(st, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	u, err := st.CreateLocalUser(ctx, idgen.New("usr-"), idgen.New("ring-"), "", "ring test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteUser(context.Background(), u.ID) })
	role, err := st.CreateRole(ctx, idgen.New("role-"), idgen.New("ring-role-"), "", []string{auth.PermDeployManage, auth.PermDeployOverride, auth.PermFleetRead}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteRole(context.Background(), role.ID) })
	if err := st.AssignUserRole(ctx, u.ID, role.ID); err != nil {
		t.Fatal(err)
	}
	return &softwareRolloutFixture{t: t, st: st, ids: ids, author: u, broker: newCommandBroker(t), vault: v}
}

// server is a server process on the fixture's database, with nothing in
// memory from any other: calling it again is the restart.
func (f *softwareRolloutFixture) server() *Server {
	f.t.Helper()
	nc, err := nats.Connect("nats://" + f.broker.addr)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(nc.Close)
	s := &Server{logger: slog.Default(), store: f.st, live: &liveConfig{}, syslog: &syslogSink{}, runs: newInflight(), nc: nc, vault: f.vault}
	s.live.setAgent(time.Hour, 0, "")
	s.auth = auth.New(context.Background(), f.st, nil, false, slog.Default())
	s.routes()
	return s
}

func (f *softwareRolloutFixture) plan(rings ...store.Ring) string {
	f.t.Helper()
	p, err := f.st.UpsertDeploymentPlan(context.Background(), store.DeploymentPlan{ID: idgen.New("plan-"), Name: "test plan", Kind: "custom", Rings: rings, CreatedBy: "test"})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteDeploymentPlan(context.Background(), p.ID) })
	return p.ID
}

// commandPackage is a package whose commands the server sends itself.
func (f *softwareRolloutFixture) commandPackage() string {
	f.t.Helper()
	id := idgen.New("sw-")
	if _, err := f.st.UpsertSoftwarePackage(context.Background(), store.SoftwarePackage{ID: id, Kind: store.KindSoftware, Name: "ringtool " + id,
		Enabled: true, Commands: map[string]store.SoftwareOps{"linux": {Install: "install-tool --key $(key)"}},
		Parameters: []store.SoftwareParameter{{Name: "key", Type: "text", Default: "none"}},
		Source:     "manual", CreatedBy: "test"}); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteSoftwarePackage(context.Background(), id) })
	return id
}

// publishedPackage is one with a published version, which goes through
// deploy jobs.
func (f *softwareRolloutFixture) publishedPackage() (pkgID, revID string) {
	f.t.Helper()
	ctx := context.Background()
	pkgID = idgen.New("sw-")
	if _, err := f.st.UpsertSoftwarePackage(ctx, store.SoftwarePackage{ID: pkgID, Kind: store.KindSoftware, Name: "ringpub " + pkgID,
		Enabled: true, Commands: map[string]store.SoftwareOps{}, Source: "manual", CreatedBy: "test"}); err != nil {
		f.t.Fatal(err)
	}
	rev, err := f.st.SaveDeployDraft(ctx, proto.DeployRevision{ID: idgen.New("rev-"), PackageID: pkgID, Label: "1", CreatedBy: "test",
		Definition: proto.DeployDefinition{Version: 1, Variants: []proto.DeployVariant{{ID: "linux", OS: "linux", Version: "1.0",
			Detection: &proto.DeployCheck{Kind: "app", Name: "ringpub"},
			Actions: map[string]proto.DeployAction{"install": {Steps: []proto.DeployStep{{ID: "s1", Name: "install",
				Script: &proto.DeployScript{Language: "shell", Source: "true", TimeoutSeconds: 60}}}}}}}}})
	if err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.PublishDeployRevision(ctx, *rev); err != nil {
		f.t.Fatal(err)
	}
	return pkgID, rev.ID
}

func (f *softwareRolloutFixture) deploy(s *Server, body string) deploySoftwareResponse {
	f.t.Helper()
	rec := serveGated(s, "POST /api/software/deploy", "POST", "/api/software/deploy", body, f.author, nil)
	if rec.Code != 200 {
		f.t.Fatalf("deploy: %d %s", rec.Code, rec.Body)
	}
	var out deploySoftwareResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		f.t.Fatal(err)
	}
	if out.RolloutID == "" || out.RunID == "" {
		f.t.Fatalf("a deployment with a plan answered without its rollout: %s", rec.Body)
	}
	return out
}

func (f *softwareRolloutFixture) act(s *Server, verb, id string) int {
	f.t.Helper()
	return serveGated(s, "POST /api/software/rollouts/{id}/"+verb, "POST", "/api/software/rollouts/"+id+"/"+verb, "", f.author, map[string]string{"id": id}).Code
}

func (f *softwareRolloutFixture) rollout(id string) *store.RingRollout {
	f.t.Helper()
	r, err := f.st.GetRingRollout(context.Background(), id)
	if err != nil || r == nil {
		f.t.Fatalf("read rollout: %v", err)
	}
	return r
}

// until steps the rollout, as the loop would, until ok says so.
func (f *softwareRolloutFixture) until(s *Server, id, what string, ok func(*store.RingRollout) bool) *store.RingRollout {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		s.stepRollout(context.Background(), id)
		r := f.rollout(id)
		if ok(r) {
			return r
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("the rollout never got to: %s; it is %+v", what, *r)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (f *softwareRolloutFixture) endSoak(id string) {
	f.t.Helper()
	r := f.rollout(id)
	past := time.Now().Add(-time.Minute)
	r.Rings[r.CurrentRing].SoakUntil = &past
	if ok, err := f.st.SaveRingRollout(context.Background(), r); err != nil || !ok {
		f.t.Fatalf("end the soak: %v %v", ok, err)
	}
}

func (f *softwareRolloutFixture) jobs(runID string) map[string]store.DeployJobRecord {
	f.t.Helper()
	list, err := f.st.ListDeployJobs(context.Background(), store.DeployJobFilter{RunID: runID})
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]store.DeployJobRecord{}
	for _, j := range list {
		out[j.Job.AgentID] = j
	}
	return out
}

func (f *softwareRolloutFixture) jobStatuses(runID string, want ...string) {
	f.t.Helper()
	jobs := f.jobs(runID)
	var got []string
	for _, id := range f.ids {
		got = append(got, jobs[id].Status)
	}
	if !slices.Equal(got, want) {
		f.t.Fatalf("job statuses %v, want %v", got, want)
	}
}

// finishJob is the endpoint reporting how its job ended.
func (f *softwareRolloutFixture) finishJob(runID, agentID, status string) {
	f.t.Helper()
	ctx := context.Background()
	j := f.jobs(runID)[agentID]
	if err := f.st.UpdateDeployJob(ctx, j.Job.ID, agentID, status, ""); err != nil {
		f.t.Fatal(err)
	}
	if err := f.st.FinishAgentAction(ctx, agentID, j.Job.ID, status, ""); err != nil {
		f.t.Fatal(err)
	}
}

func deployBody(pkgID, planID string, agents []string, extra string) string {
	ids, _ := json.Marshal(agents)
	return fmt.Sprintf(`{"package_id":%q,"operation":"install","plan_id":%q,"agent_ids":%s%s}`, pkgID, planID, ids, extra)
}

func ringState(i int, state string) func(*store.RingRollout) bool {
	return func(r *store.RingRollout) bool { return r.Rings[i].State == state }
}

func completed(r *store.RingRollout) bool { return r.Status == "completed" }
func halted(r *store.RingRollout) bool    { return r.Status == "halted" }

// The server stops while the first ring soaks. The next process finishes
// the rollout: every endpoint gets the command exactly once, with the
// parameter value the operator gave, which is stored sealed, shown nowhere
// and forgotten at the end.
func TestSoftwareRolloutResumesAfterRestartBetweenRings(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := context.Background()
	pilot := staticGroup(t, f.st, "pilot", f.ids[0])
	planID := f.plan(store.Ring{Name: "Pilot", GroupID: pilot, SuccessRate: 100, WaitMinutes: 60}, store.Ring{Name: "Rest", Percent: 100, SuccessRate: 100})

	first := f.server()
	out := f.deploy(first, deployBody(f.commandPackage(), planID, f.ids, `,"parameters":{"key":"hunter2-value"}`))
	f.until(first, out.RolloutID, "the pilot soaking", ringState(0, "soaking"))
	if got := f.broker.counts(); len(got) != 1 || got[f.ids[0]] != 1 {
		t.Fatalf("after the pilot ring, commands sent: %v", got)
	}
	payload, err := f.st.RingRolloutPayload(ctx, out.RolloutID)
	if err != nil || !strings.Contains(string(payload), "vault:") || strings.Contains(string(payload), "hunter2") {
		t.Fatalf("stored payload (%v): %s", err, payload)
	}

	second := f.server()
	second.stepRollout(ctx, out.RolloutID)
	if got := f.broker.counts(); len(got) != 1 {
		t.Fatalf("the restarted server did not wait out the soak: %v", got)
	}
	f.endSoak(out.RolloutID)
	r := f.until(second, out.RolloutID, "completion", completed)
	for _, id := range f.ids {
		if n := f.broker.counts()[id]; n != 1 {
			t.Errorf("%s was sent the command %d times, want once", id, n)
		}
	}
	if len(r.Rings[1].AgentIDs) != 2 || slices.Contains(r.Rings[1].AgentIDs, f.ids[0]) {
		t.Errorf("the second ring took %v", r.Rings[1].AgentIDs)
	}
	if n := strings.Count(f.broker.payloads(), "--key hunter2-value"); n != 3 {
		t.Errorf("%d of 3 commands had the operator's parameter value", n)
	}
	for _, path := range []string{"/api/rollouts", "/api/rollouts/" + out.RolloutID} {
		pattern := "GET /api/rollouts"
		if path != pattern[4:] {
			pattern += "/{id}"
		}
		rec := serveGated(second, pattern, "GET", path, "", f.author, map[string]string{"id": out.RolloutID})
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), out.RolloutID) || strings.Contains(rec.Body.String(), "hunter2") || strings.Contains(rec.Body.String(), "vault:") {
			t.Errorf("GET %s: %d %s", path, rec.Code, rec.Body)
		}
	}
	if payload, _ := f.st.RingRolloutPayload(ctx, out.RolloutID); string(payload) != "{}" {
		t.Errorf("a finished rollout kept its payload: %s", payload)
	}
}

// The server stops in the middle of a ring: one endpoint has the command
// and has not answered, the other was not reached. The next process sends
// only to the second, and does not guess about the first.
func TestSoftwareRolloutRestartInsideARing(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := context.Background()
	planID := f.plan(store.Ring{Name: "All", Percent: 100, SuccessRate: 100})
	f.broker.mute[f.ids[0]] = true

	first := f.server()
	// Hold the ring back, then put it where the stop would have left it.
	first.windows.at, first.windows.cacheTTL = time.Now(), time.Hour
	closed := store.MaintenanceWindow{ID: "mw-t", Name: "t", Enabled: true, StartTime: time.Now().UTC().Add(6 * time.Hour).Format("15:04"),
		DurationMinutes: 60, Timezone: "UTC", AppliesTo: []string{"deploy"}, Recurrence: "daily", Interval: 1}
	first.windows.windows = []store.MaintenanceWindow{closed}
	first.windows.members = map[string]map[string]bool{closed.ID: nil}
	out := f.deploy(first, deployBody(f.commandPackage(), planID, f.ids[:2], ""))
	r := f.until(first, out.RolloutID, "the ring waiting for its window", func(r *store.RingRollout) bool { return r.Rings[0].Note != "" })
	if got := f.broker.counts(); len(got) != 0 || r.Rings[0].Outcome.Open != 2 {
		t.Fatalf("outside the maintenance window, sent %v, outcome %+v", got, r.Rings[0].Outcome)
	}
	if _, err := f.st.StartAgentActionOnce(ctx, store.AgentAction{ID: commandActionID(out.RunID, f.ids[0]), RunID: out.RunID, AgentID: f.ids[0],
		Kind: "software_install", Summary: "test", RequestedBy: f.author.Username}); err != nil {
		t.Fatal(err)
	}

	second := f.server() // no maintenance window
	r = f.until(second, out.RolloutID, "a halt", halted)
	if got := f.broker.counts(); got[f.ids[0]] != 0 || got[f.ids[1]] != 1 {
		t.Fatalf("after the restart, commands sent: %v; want only %s", got, f.ids[1])
	}
	if o := r.Rings[0].Outcome; o.Succeeded != 1 || o.NoResponse != 1 || o.Failed != 0 {
		t.Fatalf("outcome %+v, want one success and one no response", o)
	}
}

// Published packages: the jobs of a ring are released when it starts and
// not before, a restart releases nothing twice, and a job's expiry counts
// from its release.
func TestPublishedSoftwareRolloutReleasesRingByRing(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := context.Background()
	pkgID, _ := f.publishedPackage()
	planID := f.plan(store.Ring{Name: "Pilot", GroupID: staticGroup(t, f.st, "pilot", f.ids[0]), SuccessRate: 100, WaitMinutes: 60},
		store.Ring{Name: "Rest", Percent: 100, SuccessRate: 50})

	first := f.server()
	rec := serveGated(first, "POST /api/deploy/run", "POST", "/api/deploy/run", deployBody(pkgID, planID, f.ids, `,"expire_seconds":3600`), f.author, nil)
	var out deployRunResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.RolloutID == "" {
		t.Fatalf("deploy: %d %s", rec.Code, rec.Body)
	}
	f.jobStatuses(out.RunID, "queued", "held", "held")
	// A job the endpoint already has must not go back to the queue.
	if err := f.st.UpdateDeployJob(ctx, f.jobs(out.RunID)[f.ids[0]].Job.ID, f.ids[0], "accepted", ""); err != nil {
		t.Fatal(err)
	}
	active, err := f.st.ListDeployJobs(ctx, store.DeployJobFilter{Active: true, RunID: out.RunID})
	if err != nil || len(active) != 1 {
		t.Fatalf("the dispatcher sees %d jobs (%v), want only the released one", len(active), err)
	}

	second := f.server()
	second.stepRollout(ctx, out.RolloutID)
	f.jobStatuses(out.RunID, "accepted", "held", "held")
	f.finishJob(out.RunID, f.ids[0], "succeeded")
	f.until(second, out.RolloutID, "the pilot soaking", ringState(0, "soaking"))
	second.sweepOrphanedHeldJobs(ctx)
	f.jobStatuses(out.RunID, "succeeded", "held", "held")
	before := f.jobs(out.RunID)[f.ids[1]].Job
	time.Sleep(1100 * time.Millisecond)

	third := f.server()
	f.endSoak(out.RolloutID)
	f.until(third, out.RolloutID, "the second ring running", ringState(1, "running"))
	f.jobStatuses(out.RunID, "succeeded", "queued", "queued")
	after := f.jobs(out.RunID)[f.ids[1]].Job
	if d := after.ExpiresAt.Sub(before.ExpiresAt); d < time.Second || after.ID != before.ID {
		t.Fatalf("the expiry moved by %s on release, want the hour to start then", d)
	}
	f.finishJob(out.RunID, f.ids[1], "succeeded")
	f.finishJob(out.RunID, f.ids[2], "expired")
	r := f.until(third, out.RolloutID, "completion", completed)
	if o := r.Rings[1].Outcome; o.Succeeded != 1 || o.NoResponse != 1 || o.Failed != 0 {
		t.Fatalf("an expired job is no response, not a failure: %+v", o)
	}
}

// A ring that misses its threshold halts the rollout; nothing goes to the
// next ring until someone resumes it, and the failed ring is not run again.
func TestSoftwareRolloutHaltsOnFailureAndResumes(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	planID := f.plan(store.Ring{Name: "Pilot", GroupID: staticGroup(t, f.st, "pilot", f.ids[0]), SuccessRate: 100}, store.Ring{Name: "Rest", Percent: 100})
	f.broker.fail[f.ids[0]] = true
	s := f.server()
	out := f.deploy(s, deployBody(f.commandPackage(), planID, f.ids, ""))
	r := f.until(s, out.RolloutID, "a halt", halted)
	if r.Rings[0].Outcome.Failed != 1 || r.Rings[1].State != "pending" {
		t.Fatalf("halted with rings %+v", r.Rings)
	}
	s = f.server()
	s.stepRollout(context.Background(), out.RolloutID)
	if got := f.broker.counts(); len(got) != 1 {
		t.Fatalf("a halted rollout went on after a restart: %v", got)
	}
	rec := serveGated(s, "GET /api/patches/deployments/{id}", "GET", "/api/patches/deployments/"+out.RunID, "", f.author, map[string]string{"id": out.RunID})
	if !strings.Contains(rec.Body.String(), `"status":"halted"`) {
		t.Errorf("the deployment of a halted rollout reads %s", rec.Body)
	}
	// The patch route must not reach a software rollout.
	if rec := serveGated(s, "POST /api/patches/rollouts/{id}/resume", "POST", "/api/patches/rollouts/"+out.RolloutID+"/resume", "",
		&store.User{ID: "usr-x", Username: "root", IsAdmin: true, Active: true}, map[string]string{"id": out.RolloutID}); rec.Code != http.StatusNotFound {
		t.Errorf("resuming a software rollout through /api/patches: %d", rec.Code)
	}
	if code := f.act(s, "resume", out.RolloutID); code != 200 {
		t.Fatalf("resume: %d", code)
	}
	f.until(s, out.RolloutID, "completion", completed)
	for _, id := range f.ids {
		if n := f.broker.counts()[id]; n != 1 {
			t.Errorf("%s was sent the command %d times, want once", id, n)
		}
	}
}

// Aborting cancels what has not reached an endpoint and leaves alone what
// has.
func TestSoftwareRolloutAbort(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := context.Background()
	pkgID, _ := f.publishedPackage()
	planID := f.plan(store.Ring{Name: "Pair", GroupID: staticGroup(t, f.st, "pair", f.ids[0], f.ids[1])}, store.Ring{Name: "Rest", Percent: 100})
	s := f.server()
	out := f.deployRun(s, pkgID, planID)
	if err := f.st.UpdateDeployJob(ctx, f.jobs(out.RunID)[f.ids[0]].Job.ID, f.ids[0], "accepted", ""); err != nil {
		t.Fatal(err)
	}
	if code := f.act(s, "abort", out.RolloutID); code != 200 {
		t.Fatalf("abort: %d", code)
	}
	f.jobStatuses(out.RunID, "accepted", "queued", "cancelled")
	jobs := f.jobs(out.RunID)
	if jobs[f.ids[0]].CancelRequested || !jobs[f.ids[1]].CancelRequested {
		t.Fatalf("abort asked to cancel: accepted %v, queued %v", jobs[f.ids[0]].CancelRequested, jobs[f.ids[1]].CancelRequested)
	}
	s.stepRollout(ctx, out.RolloutID)
	if r := f.rollout(out.RolloutID); r.Status != "aborted" || r.Rings[1].State != "pending" {
		t.Fatalf("after the abort: %s, %+v", r.Status, r.Rings)
	}
	if code := f.act(s, "resume", out.RolloutID); code != http.StatusConflict {
		t.Fatalf("resuming an aborted rollout: %d", code)
	}
}

func (f *softwareRolloutFixture) deployRun(s *Server, pkgID, planID string) deployRunResponse {
	f.t.Helper()
	rec := serveGated(s, "POST /api/deploy/run", "POST", "/api/deploy/run", deployBody(pkgID, planID, f.ids, ""), f.author, nil)
	var out deployRunResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.RolloutID == "" {
		f.t.Fatalf("deploy: %d %s", rec.Code, rec.Body)
	}
	return out
}

// A deleted group never widens a rollout: a ring's own group being gone
// halts it, and the package's scope being gone leaves it with nobody.
func TestSoftwareRolloutDeletedGroupReachesNobodyNew(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := context.Background()
	gone := staticGroup(t, f.st, "gone", f.ids[1])
	planID := f.plan(store.Ring{Name: "Pilot", GroupID: staticGroup(t, f.st, "pilot", f.ids[0]), WaitMinutes: 60},
		store.Ring{Name: "Early", GroupID: gone}, store.Ring{Name: "Rest", Percent: 100})
	s := f.server()
	pkgID := f.commandPackage()
	out := f.deploy(s, deployBody(pkgID, planID, f.ids, ""))
	f.until(s, out.RolloutID, "the pilot soaking", ringState(0, "soaking"))
	if _, _, err := f.st.DeleteComputerGroupAndOrphans(ctx, gone); err != nil {
		t.Fatal(err)
	}
	f.endSoak(out.RolloutID)
	r := f.until(s, out.RolloutID, "a halt", halted)
	if r.CurrentRing != 1 || !strings.Contains(r.HaltReason, "deleted") || len(f.broker.counts()) != 1 {
		t.Fatalf("halted at ring %d (%s), commands %v", r.CurrentRing+1, r.HaltReason, f.broker.counts())
	}

	// The package is now scoped to a group that no longer exists.
	pkg, err := f.st.GetSoftwarePackage(ctx, pkgID)
	if err != nil {
		t.Fatal(err)
	}
	pkg.GroupIDs = []string{gone}
	if _, err := f.st.UpsertSoftwarePackage(ctx, *pkg); err != nil {
		t.Fatal(err)
	}
	if code := f.act(s, "resume", out.RolloutID); code != 200 {
		t.Fatalf("resume: %d", code)
	}
	r = f.until(s, out.RolloutID, "completion", completed)
	if r.Rings[1].State != "skipped" || r.Rings[2].State != "skipped" || len(f.broker.counts()) != 1 {
		t.Fatalf("a scope that is gone was read as everyone: %+v, commands %v", r.Rings, f.broker.counts())
	}
}

// Later rings need the authority the deployment needed: an author who has
// been disabled since gets nothing more sent.
func TestSoftwareRolloutRechecksItsAuthor(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	planID := f.plan(store.Ring{Name: "Pilot", GroupID: staticGroup(t, f.st, "pilot", f.ids[0]), WaitMinutes: 60}, store.Ring{Name: "Rest", Percent: 100})
	s := f.server()
	out := f.deploy(s, deployBody(f.commandPackage(), planID, f.ids, ""))
	f.until(s, out.RolloutID, "the pilot soaking", ringState(0, "soaking"))
	if _, err := f.st.SetUserActive(context.Background(), f.author.ID, false); err != nil {
		t.Fatal(err)
	}
	f.endSoak(out.RolloutID)
	r := f.until(s, out.RolloutID, "a halt", halted)
	if !strings.Contains(r.HaltReason, "author") || len(f.broker.counts()) != 1 {
		t.Fatalf("halt reason %q, commands %v", r.HaltReason, f.broker.counts())
	}
}

// Without an encryption key the parameter values are not stored at all, so
// a restart halts the rollout instead of running the package's defaults.
func TestSoftwareRolloutWithoutAKeyNeverStoresValues(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	f.vault = nil
	planID := f.plan(store.Ring{Name: "Pilot", GroupID: staticGroup(t, f.st, "pilot", f.ids[0]), WaitMinutes: 60}, store.Ring{Name: "Rest", Percent: 100})
	s := f.server()
	out := f.deploy(s, deployBody(f.commandPackage(), planID, f.ids, `,"parameters":{"key":"hunter2-value"}`))
	f.until(s, out.RolloutID, "the pilot soaking", ringState(0, "soaking"))
	if payload, _ := f.st.RingRolloutPayload(context.Background(), out.RolloutID); strings.Contains(string(payload), "hunter2") {
		t.Fatalf("a parameter value was stored in the clear: %s", payload)
	}
	f.endSoak(out.RolloutID)
	r := f.until(f.server(), out.RolloutID, "a halt", halted)
	if !strings.Contains(r.HaltReason, "parameter values") || len(f.broker.counts()) != 1 {
		t.Fatalf("halt reason %q, commands %v", r.HaltReason, f.broker.counts())
	}
}

// Jobs held for a rollout nobody will advance are cancelled rather than
// left waiting: what an upgrade finds of a staged deployment that was
// running when the old server stopped.
func TestOrphanedHeldJobsAreCancelled(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := context.Background()
	pkgID, revID := f.publishedPackage()
	run := store.PatchJobRun{ID: idgen.New("run-"), ScheduleName: "test", TriggeredBy: "test"}
	job := proto.DeployJob{ID: idgen.New("act-"), RunID: run.ID, AgentID: f.ids[0], PackageID: pkgID, RevisionID: revID, Operation: "install"}
	if err := f.st.CreateDeployRun(ctx, run, []proto.DeployJob{job}, true); err != nil {
		t.Fatal(err)
	}
	f.server().sweepOrphanedHeldJobs(ctx)
	if j, _ := f.st.GetDeployJob(ctx, job.ID); j.Status != "held" {
		t.Fatalf("a run whose rollout may still be being recorded was swept: %s", j.Status)
	}
	runs, err := f.st.OrphanedHeldRuns(ctx, time.Now().Add(time.Minute))
	if err != nil || !slices.Contains(runs, run.ID) {
		t.Fatalf("orphaned runs %v (%v), want %s among them", runs, err, run.ID)
	}
	if err := f.st.CancelHeldDeployJobs(ctx, run.ID, "test"); err != nil {
		t.Fatal(err)
	}
}
