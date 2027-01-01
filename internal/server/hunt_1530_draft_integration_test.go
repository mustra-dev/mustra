package server

import (
	"context"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestResultsOfADeletedDraftAreDropped(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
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
	if _, _, err := f.st.DeleteDeployDraft(ctx, draft.ID); err != nil {
		t.Fatal(err)
	}
	event := proto.DeployEvent{JobID: job, RunID: run, AgentID: f.ids[0], Status: "succeeded"}
	if err := s.consumeDeployEvent(ctx, event); err != nil {
		t.Errorf("the result of a deleted draft's test: %v", err)
	}
	for name, bad := range map[string]proto.DeployEvent{
		"another endpoint": {JobID: job, RunID: run, AgentID: f.ids[1], Status: "succeeded"},
		"another run":      {JobID: job, RunID: "run-x", AgentID: f.ids[0], Status: "succeeded"},
		"unknown job":      {JobID: "act-x", RunID: run, AgentID: f.ids[0], Status: "succeeded"},
	} {
		if err := s.consumeDeployEvent(ctx, bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
