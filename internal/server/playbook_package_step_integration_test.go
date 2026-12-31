package server

import (
	"context"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
	"strings"
	"testing"
	"time"
)

// A published package's step ends as its job did, and only "failed" counted
// against the endpoint: a run whose package timed out was a success.
func TestPlaybookTallyCountsEveryUnfinishedJob(t *testing.T) {
	steps := []playbookStep{{Kind: "package"}, {Kind: "wait"}}
	carryOn := []playbookStep{{Kind: "package", OnFailure: "continue"}, {Kind: "wait"}}
	for _, status := range []string{"timed_out", "expired", "cancelled", "interrupted", "unsupported"} {
		rows := []store.PlaybookStepResult{{AgentID: "a", StepIndex: 0, Status: status}, {AgentID: "a", StepIndex: 1, Status: "skipped"}}
		if ok, waiting := playbookTally(steps, rows); ok != 0 || waiting != 0 {
			t.Errorf("%s: %d through, %d waiting; want neither", status, ok, waiting)
		}
		if status == stepInterrupted {
			continue // the server's own word for a walk it lost; never survivable
		}
		rows[1].Status = "succeeded"
		if ok, _ := playbookTally(carryOn, rows); ok != 1 {
			t.Errorf("%s with carry on: not counted as through", status)
		}
	}
}

// A published package's step had no limit: a job waiting for a restart or for
// an endpoint that went away held the run, and the playbook, for good.
func TestPlaybookPublishedPackageStepTimesOut(t *testing.T) {
	f := newLeftOut(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	pkg, _ := f.publishedPackage()
	run := idgen.New("run-")
	if err := f.st.CreateDeployRun(ctx, store.PatchJobRun{ID: run, TargetDesc: "test", TriggeredBy: "test"}, nil, false); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.exec(`DELETE FROM deploy_jobs WHERE run_id = $1`, run) })
	target := store.AgentRecord{AgentID: f.ids[0], Hostname: "h", OS: "linux", Arch: "amd64"}
	start := time.Now()
	status, detail := f.s.runPlaybookStep(ctx, run, playbookStep{Kind: "package", PackageID: pkg, TimeoutSeconds: 1}, target, "test")
	if status != "timed_out" || time.Since(start) > 6*time.Second || !strings.Contains(detail, "1s") {
		t.Fatalf("after %s: %s %q", time.Since(start), status, detail)
	}
}

func TestPublishedStepLimitCoversThePackage(t *testing.T) {
	step := func(seconds int) proto.DeployStep {
		return proto.DeployStep{Script: &proto.DeployScript{TimeoutSeconds: seconds}}
	}
	job := func(steps ...proto.DeployStep) proto.DeployJob {
		return proto.DeployJob{Packages: []proto.DeployPackagePlan{{Operation: "install",
			Variant: proto.DeployVariant{Actions: map[string]proto.DeployAction{"install": {Steps: steps}}}}}}
	}
	if got := publishedStepLimit(job(step(0))); got != defaultPatchStepTimeout {
		t.Errorf("a short package: %s", got)
	}
	if got := publishedStepLimit(job(step(7200), step(3600))); got < 3*time.Hour {
		t.Errorf("two steps of three hours together: %s", got)
	}
}

// A playbook sent a package's command to endpoints outside the package's
// computer groups; a deployment never does.
func TestPlaybookPackageKeepsToItsGroups(t *testing.T) {
	f := newLeftOut(t)
	ctx := context.Background()
	id := f.commandPackage()
	pkg, err := f.st.GetSoftwarePackage(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	target := store.AgentRecord{AgentID: f.ids[0], Hostname: "h", OS: "linux", Arch: "amd64"}
	for name, groups := range map[string][]string{"another group": {f.group}, "a deleted group": {"cgrp-gone"}} {
		pkg.GroupIDs = groups
		if _, err := f.st.UpsertSoftwarePackage(ctx, *pkg); err != nil {
			t.Fatal(err)
		}
		status, detail := f.s.runPlaybookStep(ctx, idgen.New("run-"), playbookStep{Kind: "package", PackageID: id}, target, "test")
		if status != "skipped" || !strings.Contains(detail, "computer groups") {
			t.Errorf("%s: %s %q", name, status, detail)
		}
	}
}

// A published package outside its scope failed the endpoint's playbook, where
// a command package was skipped and the playbook went on.
func TestPlaybookPublishedPackageOutsideItsGroupsIsSkipped(t *testing.T) {
	f := newLeftOut(t)
	ctx := context.Background()
	id, _ := f.publishedPackage()
	pkg, err := f.st.GetSoftwarePackage(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	target := store.AgentRecord{AgentID: f.ids[0], Hostname: "h", OS: "linux", Arch: "amd64"}
	run := func() (string, string) {
		return f.s.runPlaybookStep(ctx, idgen.New("run-"), playbookStep{Kind: "package", PackageID: id, TimeoutSeconds: 1}, target, "test")
	}
	for name, groups := range map[string][]string{"another group": {f.group}, "a deleted group": {"cgrp-gone"}} {
		pkg.GroupIDs = groups
		if _, err := f.st.UpsertSoftwarePackage(ctx, *pkg); err != nil {
			t.Fatal(err)
		}
		if status, detail := run(); status != "skipped" || !strings.Contains(detail, "computer groups") {
			t.Errorf("%s: %s %q", name, status, detail)
		}
	}
	// Switched off is a mistake to look at, not a package that does not apply.
	pkg.Enabled = false
	if _, err := f.st.UpsertSoftwarePackage(ctx, *pkg); err != nil {
		t.Fatal(err)
	}
	if status, detail := run(); status != "failed" || !strings.Contains(detail, "disabled") {
		t.Errorf("a disabled package: %s %q", status, detail)
	}
}
