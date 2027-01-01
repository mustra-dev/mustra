package agent

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/mustra-dev/mustra/internal/deploylog"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	bolt "go.etcd.io/bbolt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDeployBranchAndValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix command integration; Windows execution checked by platform tests")
	}
	dir := t.TempDir()
	st, e := OpenStore(filepath.Join(dir, "agent.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer st.Close()
	marker := filepath.Join(dir, "installed")
	a := New(Config{DataDir: filepath.Join(dir, "agent.db")})
	a.store = st
	a.agentID = "agt-test"
	logs, e := deploylog.Open(filepath.Join(dir, "logs"), proto.DefaultDeploySettings().EndpointLogs)
	if e != nil {
		t.Fatal(e)
	}
	action := proto.DeployAction{Validation: &proto.DeployCheck{Kind: "file_exists", Path: marker}, Steps: []proto.DeployStep{{ID: "branch", If: &proto.DeployCheck{Kind: "file_exists", Path: marker}, Then: []proto.DeployStep{{ID: "wrong", Script: &proto.DeployScript{Language: "shell", Source: "exit 9"}}}, Else: []proto.DeployStep{{ID: "install", Script: &proto.DeployScript{Language: "shell", Source: "touch \"$MUSTRA_PARAM_path\""}}}}}}
	p := proto.DeployPackagePlan{PackageID: "sw-test", Operation: "install", Parameters: map[string]string{"path": marker}, Variant: proto.DeployVariant{OS: runtime.GOOS, Detection: &proto.DeployCheck{Kind: "file_exists", Path: marker}, Actions: map[string]proto.DeployAction{"install": action}}}
	state := deployState{Job: proto.DeployJob{ID: "job-test", AgentID: a.agentID, Packages: []proto.DeployPackagePlan{p}, Settings: proto.DefaultDeploySettings()}, Status: "queued", Done: map[string]bool{}, Branches: map[string]bool{}}
	if e = st.acceptDeploy(state.Job); e != nil {
		t.Fatal(e)
	}
	runner := deployRunner{a: a, st: &state, log: logs}
	t.Cleanup(func() {
		if state.Workspace != "" {
			os.RemoveAll(state.Workspace)
		}
	})
	if e = runner.run(context.Background()); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(marker); e != nil {
		t.Fatal("installer did not run")
	}
	if state.Done["sw-test:wrong"] {
		t.Fatal("untaken branch ran")
	}
	if e = st.acceptDeploy(state.Job); e != nil {
		t.Fatal(e)
	}
	states, e := st.deployStates()
	if e != nil || len(states) != 1 || !states[0].Done["sw-test:install"] {
		t.Fatal("duplicate acceptance lost checkpoint")
	}
}
func TestDeploySensorErrorsDoNotChooseElse(t *testing.T) {
	a := New(Config{})
	r := deployRunner{a: a}
	p := proto.DeployPackagePlan{}
	c := proto.DeployCheck{Kind: "sensor", SensorID: "unknown", Quantifier: "none"}
	if ok, e := r.check(context.Background(), p, &c); e == nil || ok {
		t.Fatalf("sensor error treated as boolean: %v %v", ok, e)
	}
}
func TestDeployCancellationSurvivesCheckpoint(t *testing.T) {
	s, e := OpenStore(filepath.Join(t.TempDir(), "state.db"))
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	job := proto.DeployJob{ID: "one", Packages: []proto.DeployPackagePlan{{PackageID: "app"}}}
	if e = s.acceptDeploy(job); e != nil {
		t.Fatal(e)
	}
	states, _ := s.deployStates()
	if e = s.cancelDeploy(job.ID); e != nil {
		t.Fatal(e)
	}
	if e = s.saveDeploy(&states[0]); e != nil {
		t.Fatal(e)
	}
	if !states[0].Cancel {
		t.Fatal("checkpoint cleared cancellation")
	}
	raw, _ := json.Marshal(states[0])
	if len(raw) == 0 {
		t.Fatal("missing state")
	}
}

func deployTestRunner(t *testing.T) *deployRunner {
	t.Helper()
	dir := t.TempDir()
	st, e := OpenStore(filepath.Join(dir, "state.db"))
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { st.Close() })
	a := New(Config{DataDir: filepath.Join(dir, "state.db")})
	a.store = st
	a.agentID = "agt-test"
	l, e := deploylog.Open(filepath.Join(dir, "logs"), proto.DefaultDeploySettings().EndpointLogs)
	if e != nil {
		t.Fatal(e)
	}
	job := proto.DeployJob{ID: idgen.New("act-test-"), AgentID: a.agentID, Settings: proto.DefaultDeploySettings(), Packages: []proto.DeployPackagePlan{{PackageID: "app"}}}
	if e = st.acceptDeploy(job); e != nil {
		t.Fatal(e)
	}
	r := &deployRunner{a: a, log: l, st: &deployState{Job: job, Status: "queued", Done: map[string]bool{}, Branches: map[string]bool{}}}
	t.Cleanup(func() {
		if r.st.Workspace != "" {
			os.RemoveAll(r.st.Workspace)
		}
	})
	return r
}
func TestDeployFilesAreLazyAndVerified(t *testing.T) {
	r := deployTestRunner(t)
	var downloads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) { downloads.Add(1); io.WriteString(w, "payload") }))
	defer server.Close()
	sum := sha256.Sum256([]byte("payload"))
	p := proto.DeployPackagePlan{PackageID: "app", Files: map[string]proto.PackageFileRef{"needed": {Name: "payload.bin", SHA256: fmt.Sprintf("%x", sum), URL: server.URL}}}
	if _, e := r.stage(context.Background(), p, proto.DeployAction{}, proto.DeployStep{}); e != nil {
		t.Fatal(e)
	}
	if downloads.Load() != 0 {
		t.Fatal("command-only action downloaded files")
	}
	a := proto.DeployAction{RequireFiles: true}
	step := proto.DeployStep{Files: []string{"needed"}}
	dir, e := r.stage(context.Background(), p, a, step)
	if e != nil {
		t.Fatal(e)
	}
	if got, e := os.ReadFile(filepath.Join(dir, "payload.bin")); e != nil || string(got) != "payload" {
		t.Fatal("staged payload", e)
	}
	if _, e = r.stage(context.Background(), p, a, step); e != nil {
		t.Fatal(e)
	}
	if downloads.Load() != 1 {
		t.Fatal("verified cache was not reused")
	}
	// Corruption must be detected and replaced before an installer sees the file.
	if e = os.WriteFile(filepath.Join(filepath.Dir(r.a.cfg.DataDir), "deploy", "cache", fmt.Sprintf("%x", sum)), []byte("corrupt"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = r.stage(context.Background(), p, a, step); e != nil {
		t.Fatal(e)
	}
	if downloads.Load() != 2 {
		t.Fatal("corrupt cache was trusted")
	}
}
func TestDeployRebootCheckpointDoesNotRepeatCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix shell")
	}
	r := deployTestRunner(t)
	marker := filepath.Join(t.TempDir(), "installed")
	a := proto.DeployAction{ValidateAfterReboot: true, Validation: &proto.DeployCheck{Kind: "file_exists", Path: marker}, Steps: []proto.DeployStep{{ID: "installer", Script: &proto.DeployScript{Language: "shell", Source: "printf x >> \"$MUSTRA_PARAM_path\""}}}}
	r.st.Job.Packages = []proto.DeployPackagePlan{{PackageID: "app", Operation: "install", Parameters: map[string]string{"path": marker}, Variant: proto.DeployVariant{OS: runtime.GOOS, Detection: &proto.DeployCheck{Kind: "file_exists", Path: marker}, Actions: map[string]proto.DeployAction{"install": a}}}}
	var wait deployWait
	if e := r.run(context.Background()); !errors.As(e, &wait) || wait.status != "reboot_required" {
		t.Fatal("expected reboot checkpoint", e)
	}
	if e := r.run(context.Background()); !errors.As(e, &wait) {
		t.Fatal("validation did not wait for actual reboot", e)
	}
	r.st.RebootAt -= 3600 // A different boot time simulates the next boot without rebooting the test host.
	if e := r.run(context.Background()); e != nil {
		t.Fatal(e)
	}
	raw, _ := os.ReadFile(marker)
	if string(raw) != "x" {
		t.Fatal("installer repeated after reboot", string(raw))
	}
}

// An installer that asks for a restart, in a package validated after one, had
// its endpoint restarted twice.
func TestDeployRestartsOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix shell")
	}
	for _, c := range []struct {
		name  string
		codes []string // the exit code of each step
		want  int
	}{
		{"asked for by the last step", []string{"0", "3010"}, 1},
		{"asked for by an earlier step", []string{"3010", "0"}, 2},
		{"not asked for", []string{"0"}, 1},
		{"asked for by every step", []string{"3010", "3010"}, 2},
	} {
		r := deployTestRunner(t)
		there := filepath.Join(t.TempDir(), "installed")
		if e := os.WriteFile(there, nil, 0o600); e != nil {
			t.Fatal(e)
		}
		a := proto.DeployAction{ValidateAfterReboot: true, Validation: &proto.DeployCheck{Kind: "file_exists", Path: there}}
		for i, code := range c.codes {
			// A shell's exit code ends at 255.
			a.Steps = append(a.Steps, proto.DeployStep{ID: fmt.Sprint("s", i), RebootCodes: []int{194}, Script: &proto.DeployScript{Language: "shell", Source: "exit " + strings.Replace(code, "3010", "194", 1)}})
		}
		r.st.Job.Packages = []proto.DeployPackagePlan{{PackageID: "app", Operation: "install", Variant: proto.DeployVariant{OS: runtime.GOOS,
			Detection: &proto.DeployCheck{Kind: "file_exists", Path: "/nonexistent"}, Actions: map[string]proto.DeployAction{"install": a}}}}
		restarts := 0
		var wait deployWait
		e := r.run(context.Background())
		for ; errors.As(e, &wait) && wait.status == "reboot_required" && restarts < 5; e = r.run(context.Background()) {
			restarts++
			r.st.RebootAt -= 3600
		}
		if e != nil || restarts != c.want {
			t.Errorf("%s: %d restarts, %v; want %d", c.name, restarts, e, c.want)
		}
	}
}

func TestOldFinishedDeploymentsAreForgotten(t *testing.T) {
	r := deployTestRunner(t)
	st := r.a.store
	for id, status := range map[string]string{"done": "succeeded", "waiting": "reboot_required"} {
		job := proto.DeployJob{ID: id, Packages: []proto.DeployPackagePlan{{PackageID: "app"}}}
		if e := st.saveDeploy(&deployState{Job: job, Status: status}); e != nil {
			t.Fatal(e)
		}
	}
	stored := func() (ids []string) {
		_ = st.db.View(func(tx *bolt.Tx) error {
			return tx.Bucket(deployBucket).ForEach(func(k, _ []byte) error {
				if !strings.HasPrefix(string(k), "act-test-") {
					ids = append(ids, string(k))
				}
				return nil
			})
		})
		return ids
	}
	if e := st.pruneDeploys(time.Now().Add(deployJobsKept - time.Hour)); e != nil || strings.Join(stored(), " ") != "done waiting" {
		t.Errorf("forgotten too early: %v, %v", stored(), e)
	}
	if e := st.pruneDeploys(time.Now().Add(deployJobsKept + time.Hour)); e != nil || strings.Join(stored(), " ") != "waiting" {
		t.Errorf("a finished one is kept, or a waiting one lost: %v, %v", stored(), e)
	}
}
func TestDeployRecoveryMarksUncertainCommandInterrupted(t *testing.T) {
	r := deployTestRunner(t)
	r.st.ActiveStep = "app:installer"
	if e := r.a.store.saveDeploy(r.st); e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	r.a.runDeployLoop(ctx)
	if states, e := r.a.store.deployStates(); e != nil || len(states) != 0 {
		t.Fatal("uncertain command remained dispatchable", states, e)
	}
	raw, e := os.ReadFile(filepath.Join(filepath.Dir(r.a.cfg.DataDir), "deploy", "logs", "active.log"))
	if e != nil || !strings.Contains(string(raw), `"status":"interrupted"`) {
		t.Fatal("missing interrupted outcome", e)
	}
}

func deployStages(t *testing.T, r *deployRunner) (stages []string) {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join(filepath.Dir(r.a.cfg.DataDir), "logs", "active.log"))
	if e != nil {
		t.Fatal(e)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		var ev proto.DeployEvent
		if e := json.Unmarshal([]byte(line), &ev); e != nil {
			t.Fatal(e)
		}
		stages = append(stages, ev.Stage)
	}
	return stages
}

// A job that waits is tried again every few seconds. The log says once what
// it waits for, and then goes on where the wait ends.
func TestDeployWaitIsReportedOnce(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix shell")
	}
	r := deployTestRunner(t)
	var up atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !up.Load() {
			// Broken off, as a dropped network does: the error names a new
			// source port each time.
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
			return
		}
		io.WriteString(w, "payload")
	}))
	defer server.Close()
	sum := sha256.Sum256([]byte("payload"))
	a := proto.DeployAction{RequireFiles: true, Steps: []proto.DeployStep{{ID: "installer", Files: []string{"f"}, Script: &proto.DeployScript{Language: "shell", Source: "true"}}}}
	r.st.Job.Packages = []proto.DeployPackagePlan{{PackageID: "app", Operation: "install",
		Files:   map[string]proto.PackageFileRef{"f": {Name: "payload.bin", SHA256: fmt.Sprintf("%x", sum), URL: server.URL}},
		Variant: proto.DeployVariant{OS: runtime.GOOS, Detection: &proto.DeployCheck{Kind: "file_exists", Path: "/nonexistent"}, Actions: map[string]proto.DeployAction{"install": a}}}}
	try := func() bool {
		var wait deployWait
		e := r.run(context.Background())
		if errors.As(e, &wait) {
			r.wait(wait)
			return true
		}
		if e != nil {
			t.Fatal(e)
		}
		return false
	}
	for range 5 {
		if !try() {
			t.Fatal("the job did not wait for its download")
		}
	}
	first := deployStages(t, r)
	if n := strings.Count(strings.Join(first, " "), "waiting_download"); n != 1 || strings.Count(strings.Join(first, " "), "action") != 1 {
		t.Fatalf("five tries at the same download were logged as %v", first)
	}
	// Still alive, for a server that gives up on what it does not hear of.
	r.st.WaitingAt = time.Now().Add(-2 * waitRepeat)
	try()
	if got := deployStages(t, r); len(got) != len(first)+1 {
		t.Fatalf("a long wait was not repeated: %v", got)
	}
	up.Store(true)
	if try() {
		t.Fatal("the job still waits")
	}
	got := strings.Join(deployStages(t, r)[len(first)+1:], " ")
	if !strings.HasPrefix(got, "action download command ") {
		t.Fatalf("after the wait the log goes on with %q", got)
	}
}

// The same through the loop, which reads the job back between tries.
func TestDeployLoopRemembersTheWait(t *testing.T) {
	r := deployTestRunner(t)
	r.st.Waiting, r.st.WaitingAt, r.st.Status = "waiting_user x", time.Now(), "waiting_user"
	if e := r.a.store.saveDeploy(r.st); e != nil {
		t.Fatal(e)
	}
	states, e := r.a.store.deployStates()
	if e != nil || len(states) != 1 {
		t.Fatal(states, e)
	}
	r.st = &states[0]
	r.wait(deployWait{"waiting_user", "x"})
	if _, e := os.Stat(filepath.Join(filepath.Dir(r.a.cfg.DataDir), "logs", "active.log")); e == nil && len(deployStages(t, r)) != 0 {
		t.Fatal("the wait was reported again after a restart")
	}
	r.wait(deployWait{"waiting_user", "y"})
	if got := deployStages(t, r); len(got) != 1 {
		t.Fatalf("another reason to wait was logged as %v", got)
	}
}

// A restart empties the temporary directory on macOS and on most Linux
// systems, and a package that restarts between two steps failed at the second.
func TestDeployGoesOnAfterARestartEmptiedTheTemporaryDirectory(t *testing.T) {
	r := deployTestRunner(t)
	r.st.Workspace = filepath.Join(t.TempDir(), "mustra-deploy-gone")
	p := r.st.Job.Packages[0]
	dir, err := r.stage(t.Context(), p, proto.DeployAction{}, proto.DeployStep{ID: "second"})
	if err != nil {
		t.Fatalf("the step after the restart: %v", err)
	}
	defer os.RemoveAll(r.st.Workspace)
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Errorf("no folder to run in: %v", err)
	}
}

// The server ends a cancelled job on this answer, so it has to be exact.
func TestCancelOfAnUnknownDeployment(t *testing.T) {
	st := openTestStore(t)
	a := &Agent{store: st, agentID: "agt-1"}
	cancel := func(id string) proto.AgentCommandResult {
		raw, _ := json.Marshal(proto.AgentCommand{Cmd: "cancel_deploy", ActionID: id})
		return a.handleCommand(t.Context(), raw, nil)
	}
	if got := cancel("gone"); got.OK || got.Error != proto.UnknownDeployRefusal {
		t.Errorf("before any job: %+v", got)
	}
	if err := st.acceptDeploy(proto.DeployJob{ID: "known", Packages: []proto.DeployPackagePlan{{}}}); err != nil {
		t.Fatal(err)
	}
	if got := cancel("gone"); got.OK || got.Error != proto.UnknownDeployRefusal {
		t.Errorf("beside another job: %+v", got)
	}
	if got := cancel("known"); !got.OK {
		t.Errorf("a job it has: %+v", got)
	}
}
