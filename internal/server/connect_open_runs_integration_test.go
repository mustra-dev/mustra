package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// A run exported while it was going is exported once more when it has ended,
// and not for the stages in between.
func TestExportSendsHowARunEnded(t *testing.T) {
	s, st, agents := rolloutFixture(t)
	ctx := context.Background()
	dir := t.TempDir()
	t.Setenv("MUSTRA_EXPORT_DIR", dir)

	// statusesOf runs the export and returns what it sent about the run.
	statusesOf := func(cfgID, runID string) []string {
		t.Helper()
		_ = os.Remove(filepath.Join(dir, "out.json"))
		cfg, err := st.GetExportConfig(ctx, cfgID)
		if err != nil || cfg == nil {
			t.Fatal(cfg, err)
		}
		if _, _, err := s.executeExport(ctx, *cfg); err != nil {
			t.Fatal(err)
		}
		body, err := os.ReadFile(filepath.Join(dir, "out.json"))
		if os.IsNotExist(err) {
			return nil // nothing new
		}
		var rows []map[string]any
		if err != nil || json.Unmarshal(body, &rows) != nil {
			t.Fatalf("%v: %s", err, body)
		}
		var got []string
		for _, row := range rows {
			if row["id"] == runID {
				got = append(got, row["status"].(string))
			}
		}
		return got
	}
	export := func(source exportSource) string {
		t.Helper()
		c, err := st.UpsertExportConfig(ctx, store.ExportConfig{ID: idgen.New("exp-"), Name: "e", Source: string(source), Format: "json", Destination: "file", Target: "out.json"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteExportConfig(context.Background(), c.ID) })
		return c.ID
	}
	expect := func(when string, got []string, want string) {
		t.Helper()
		if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || got[0] != want) {
			t.Errorf("%s: exported %q, want %q", when, got, want)
		}
	}

	run, act := idgen.New("run-"), idgen.New("act-")
	if err := st.RecordPatchJobRun(ctx, store.PatchJobRun{ID: run, ScheduleName: "nightly", AgentCount: 1, TriggeredBy: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := st.StartAgentAction(ctx, store.AgentAction{ID: act, RunID: run, AgentID: agents[0], Kind: "patch_apply"}); err != nil {
		t.Fatal(err)
	}
	deployments := export(sourceDeployments)
	expect("a deployment under way", statusesOf(deployments, run), "running")
	expect("still under way", statusesOf(deployments, run), "")
	if err := st.FinishAgentAction(ctx, agents[0], act, "verifying", ""); err != nil {
		t.Fatal(err)
	}
	expect("being checked after a restart", statusesOf(deployments, run), "")
	if err := st.FinishAgentAction(ctx, agents[0], act, "failed", ""); err != nil {
		t.Fatal(err)
	}
	expect("ended", statusesOf(deployments, run), "failed")
	expect("ended and sent", statusesOf(deployments, run), "")

	play := idgen.New("run-")
	if err := st.StartPlaybookRun(ctx, store.PlaybookRun{ID: play, Name: "p", AgentCount: 1, TriggeredBy: "test"}); err != nil {
		t.Fatal(err)
	}
	playbooks := export(sourcePlaybooks)
	expect("a playbook under way", statusesOf(playbooks, play), "running")
	if err := st.SetPlaybookRunStatus(ctx, play, "awaiting_approval"); err != nil {
		t.Fatal(err)
	}
	expect("waiting for an approval", statusesOf(playbooks, play), "")
	if _, err := st.FinishPlaybookRun(ctx, play, "succeeded"); err != nil {
		t.Fatal(err)
	}
	expect("playbook ended", statusesOf(playbooks, play), "succeeded")
	expect("playbook ended and sent", statusesOf(playbooks, play), "")
}
