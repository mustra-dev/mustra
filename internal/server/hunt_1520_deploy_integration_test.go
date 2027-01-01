package server

import (
	"context"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

// A removal that other software needs is refused with the name of that
// software, not an ID that is shown nowhere.
func TestRemovalNamesWhatNeedsThePackage(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	ctx := context.Background()
	runtime, rev := f.published("install", "remove")
	app, _ := f.published("install")
	for _, parent := range []string{app.ID, "sw-deleted"} {
		if err := f.st.RecordDeployInstallation(ctx, f.ids[0], proto.DeployPackagePlan{PackageID: parent, Operation: "install", Variant: proto.DeployVariant{
			Actions: map[string]proto.DeployAction{"install": {Dependencies: []proto.DeployDependency{{PackageID: runtime.ID}}}}}}); err != nil {
			t.Fatal(err)
		}
	}
	target := s.agentByID(ctx, f.ids[0])
	_, err := s.planDeploy(ctx, runtime, rev, *target, deployRequest{Operation: "remove"})
	if err == nil || !strings.Contains(err.Error(), app.Name) || !strings.Contains(err.Error(), "sw-deleted (no longer in the library)") {
		t.Errorf("the refusal says %v", err)
	}
}

// Deleting a draft while an endpoint tests it left that test in progress.
func TestDeletingADraftEndsItsTests(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	ctx := context.Background()
	pkg, published := f.published("install")
	draft, err := f.st.SaveDeployDraft(ctx, proto.DeployRevision{ID: idgen.New("rev-"), PackageID: pkg.ID, Label: "2", CreatedBy: "test", Definition: published.Definition})
	if err != nil {
		t.Fatal(err)
	}
	run, job := idgen.New("run-"), idgen.New("act-")
	if err := f.st.CreateDeployRun(ctx, store.PatchJobRun{ID: run, ScheduleName: "test", TriggeredBy: "test"}, []proto.DeployJob{{ID: job, RunID: run, AgentID: f.ids[0],
		PackageID: pkg.ID, RevisionID: draft.ID, Operation: "install"}}); err != nil {
		t.Fatal(err)
	}
	if n, deleted, err := f.st.DeleteDeployDraft(ctx, draft.ID); err != nil || !deleted || n != 1 {
		t.Fatal(n, deleted, err)
	}
	if a, err := f.st.GetAgentAction(ctx, job); err != nil || a.Status != "cancelled" || a.FinishedAt == nil {
		t.Errorf("the test is %+v (%v)", a, err)
	}
}
