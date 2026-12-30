package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// What another system answered comes cut anywhere, here inside a letter. The
// failure has to be on record all the same: without it an integration looks
// healthy, and an export that never notes its run is due again at once.
func TestFailuresWithBrokenTextAreRecorded(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	broken := "502 " + strings.Repeat("ü", 400)[:599] + "\x00"
	in := Integration{ID: idgen.New("int-"), Name: "broken text", Kind: "slack", Config: map[string]string{}, Events: []string{}}
	if err := s.SaveIntegration(ctx, in, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteIntegration(context.Background(), in.ID) })
	if err := s.RecordIntegrationResult(ctx, in.ID, errors.New(broken)); err != nil {
		t.Errorf("integration: %v", err)
	}
	var got string
	if err := s.pool.QueryRow(ctx, `SELECT last_error FROM integrations WHERE id = $1`, in.ID).Scan(&got); err != nil || !strings.HasPrefix(got, "502 ü") || len(got) > 500 {
		t.Errorf("integration has %q (%v)", got, err)
	}
	ex, err := s.UpsertExportConfig(ctx, ExportConfig{ID: idgen.New("exp-"), Name: "broken text", Source: "endpoints", Format: "json", Destination: "webhook"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteExportConfig(context.Background(), ex.ID) })
	if err := s.RecordExportRun(ctx, ex.ID, 0, broken); err != nil {
		t.Errorf("export: %v", err)
	}
	if ex, err = s.GetExportConfig(ctx, ex.ID); err != nil || ex.LastRunAt == nil || !strings.HasPrefix(ex.LastError, "502 ü") {
		t.Errorf("export: %+v, %v", ex, err)
	}
}

// How far an export got belongs to its source: renaming keeps it, another
// source starts over.
func TestExportCursorBelongsToItsSource(t *testing.T) {
	s := openTestStore(t)
	ctx := context.Background()
	c := ExportConfig{ID: idgen.New("exp-"), Name: "a", Source: "deployments", Format: "json", Destination: "webhook"}
	if _, err := s.UpsertExportConfig(ctx, c); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.DeleteExportConfig(context.Background(), c.ID) })
	if err := s.SetExportCursor(ctx, c.ID, c.Source, "2026-12-01T00:00:00Z", []string{"run-1"}, map[string]string{"run-1": "running"}); err != nil {
		t.Fatal(err)
	}
	c.Name = "b"
	if got, err := s.UpsertExportConfig(ctx, c); err != nil || got.Cursor == "" || len(got.CursorSeen) != 1 {
		t.Errorf("after a rename: %+v, %v", got, err)
	}
	c.Source = "playbooks"
	if got, err := s.UpsertExportConfig(ctx, c); err != nil || got.Cursor != "" || len(got.CursorSeen) != 0 {
		t.Errorf("after a change of source: %+v, %v", got, err)
	}
}

func TestFailureText(t *testing.T) {
	for in, want := range map[string]string{"": "", "abcd": "abcd", "abcde": "abcd", "aü": "aü", "aaaü": "aaa", "a\xffb": "a\uFFFD", "a\x00b": "ab"} {
		if got := failureText(in, 4); got != want || !utf8.ValidString(got) {
			t.Errorf("failureText(%q) = %q, want %q", in, got, want)
		}
	}
}
