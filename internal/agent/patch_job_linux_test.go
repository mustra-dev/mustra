package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// runPatchJob sends the agent an apply_patches command and returns what it
// queued for the server: the job's final result and the last patch_status.
func runPatchJob(t *testing.T, a *Agent, names ...string) (res proto.AgentActionResult, status *proto.PatchStatus) {
	t.Helper()
	cmd := proto.AgentCommand{Cmd: "apply_patches", RunID: "run", ActionID: "act", Patches: names, Selective: len(names) > 0}
	if r := a.handleCommand(t.Context(), commandOf(t, cmd), nil); !r.OK {
		t.Fatal(r.Error)
	}
	deadline := time.Now().Add(20 * time.Second)
	for a.patchJobs.Load() > 0 {
		if time.Now().After(deadline) {
			t.Fatal("the job never ended")
		}
		time.Sleep(10 * time.Millisecond)
	}
	queued, err := a.store.PeekBatch(100)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range queued {
		var r proto.AgentActionResult
		if json.Unmarshal(e.Msg.Payload, &r) == nil && r.ActionID == "act" && !r.Progress {
			res = r
		}
		var snap proto.SensorSnapshot
		if json.Unmarshal(e.Msg.Payload, &snap) == nil && snap.Sensor == proto.SensorPatchStatus {
			status = &proto.PatchStatus{}
			if err := json.Unmarshal(snap.Data, status); err != nil {
				t.Fatal(err)
			}
		}
	}
	if res.ActionID == "" {
		t.Fatal("the job reported no result")
	}
	return res, status
}

// A held package is left alone, and the list of pending updates does not show
// it: gone from there is not the same as installed.
func TestAHeldPackageIsNotReportedAsInstalled(t *testing.T) {
	fakeAptSystem(t, map[string]string{"apt-get": "", "apt": "", "apt-cache": "", "apt-mark": "echo demo"})
	res, _ := runPatchJob(t, helpAgent(t), "demo")
	if strings.Contains(res.Detail, "Verified") || !strings.Contains(res.Detail, "held package(s): demo") {
		t.Errorf("only a held package: %q", res.Detail)
	}
	res, _ = runPatchJob(t, helpAgent(t), "demo", "other")
	if !strings.Contains(res.Detail, "Verified: all 1 update(s)") {
		t.Errorf("a held package and another: %q", res.Detail)
	}
}

// An update still being phased in is left alone too.
func TestAPhasedUpdateIsNotReportedAsInstalled(t *testing.T) {
	fakeAptSystem(t, map[string]string{"apt": "", "apt-mark": "",
		"apt-cache": "echo '     500 (phased 10%)'",
		"apt-get":   `case "$*" in *Always-Include*) echo "Inst demo [1] (2 x)";; esac`})
	res, _ := runPatchJob(t, helpAgent(t), "demo")
	if strings.Contains(res.Detail, "Verified") || !strings.Contains(res.Detail, "phasing in the update") {
		t.Errorf("%q", res.Detail)
	}
}

// The check after a job is a package manager too, and can hang like one. The
// job must still end: while it runs, the agent does not update itself.
func TestAPatchJobEndsWhenItsCheckHangs(t *testing.T) {
	old := patchCheckTimeout
	patchCheckTimeout = 300 * time.Millisecond
	t.Cleanup(func() { patchCheckTimeout = old })
	fakeAptSystem(t, map[string]string{"apt-get": "", "apt-cache": "", "apt-mark": "", "apt": "exec /bin/sleep 60"})
	res, _ := runPatchJob(t, helpAgent(t), "demo")
	if strings.Contains(res.Detail, "Verified") {
		t.Errorf("%q", res.Detail)
	}
}

// The job's own check is a check: a notice that the last one failed must not
// outlive it.
func TestAPatchJobReportsHowItsCheckWent(t *testing.T) {
	fakeAptSystem(t, map[string]string{"apt-get": "", "apt": "", "apt-cache": "", "apt-mark": ""})
	if _, status := runPatchJob(t, helpAgent(t), "demo"); status == nil || !status.OK {
		t.Errorf("the check's outcome was not reported: %+v", status)
	}
}
