package store

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// Changing a playbook's steps leaves everything else alone, above all that
// its group was deleted, and never overwrites somebody else's edit.
func TestUpdatePlaybookStepsChangesOnlySteps(t *testing.T) {
	dsn := os.Getenv("MUSTRA_TEST_DEPLOY_DSN")
	if dsn == "" {
		t.Skip("set MUSTRA_TEST_DEPLOY_DSN to disposable Postgres")
	}
	ctx := context.Background()
	s, err := Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	id := idgen.New("pb-steps-test-")
	if err := s.UpsertPlaybook(ctx, Playbook{ID: id, Name: id, Enabled: true, Steps: json.RawMessage(`[{"id":"a"}]`), UpdatedBy: "one"}, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.pool.Exec(context.Background(), `DELETE FROM playbooks WHERE id = $1`, id) })
	if _, err := s.pool.Exec(ctx, `UPDATE playbooks SET group_deleted = true WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	was, err := s.GetPlaybook(ctx, id)
	if err != nil || was == nil {
		t.Fatal(was, err)
	}
	if err := s.UpdatePlaybookSteps(ctx, id, was.Steps, []byte(`[{"id":"b"}]`), "two"); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetPlaybook(ctx, id)
	if err != nil || got == nil {
		t.Fatal(got, err)
	}
	if !got.GroupDeleted || !got.Enabled || got.UpdatedBy != "two" || string(got.Steps) == string(was.Steps) {
		t.Errorf("after the change: %+v", got)
	}
	if err := s.UpdatePlaybookSteps(ctx, id, was.Steps, []byte(`[{"id":"c"}]`), "three"); err == nil {
		t.Error("an edit made since was overwritten")
	}
}
