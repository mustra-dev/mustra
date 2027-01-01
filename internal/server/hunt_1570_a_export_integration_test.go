package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// A file with a name of its own is replaced at every run, except that one
// with nothing to list was skipped: it went on showing the last findings of
// a fleet that has none.
func TestAnExportWithNothingLeftEmptiesItsFile(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	dir := t.TempDir()
	t.Setenv("MUSTRA_EXPORT_DIR", dir)
	export := func(source exportSource, format, target string) {
		t.Helper()
		c, err := f.st.UpsertExportConfig(ctx, store.ExportConfig{ID: idgen.New("exp-"), Name: "e", Source: string(source), Format: format,
			Destination: "file", Target: target, IntervalMinutes: 5, Enabled: true, SavedQuestionID: f.emptyQuestion(source)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteExportConfig(context.Background(), c.ID) })
		if n, _, err := s.executeExport(ctx, *c); err != nil || n != 0 {
			t.Fatalf("%s: %d rows, %v; this test needs none", source, n, err)
		}
	}
	for format, want := range map[string]string{"json": "[]", "csv": "", "ndjson": "", "cef": "", "syslog": ""} {
		name := "now." + format
		if err := os.WriteFile(filepath.Join(dir, name), []byte("yesterday's rows"), 0o600); err != nil {
			t.Fatal(err)
		}
		export(sourceQuestion, format, name)
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(got) != want {
			t.Errorf("%s: the file holds %q (%v), want %q", format, got, err, want)
		}
	}
	// A directory gets a file for each run that has rows, as the guide says.
	export(sourceQuestion, "json", "daily/")
	if got, _ := filepath.Glob(filepath.Join(dir, "daily", "*")); len(got) != 0 {
		t.Errorf("a run without rows left %v", got)
	}
	// An incremental export's file holds the runs before this one.
	c := store.ExportConfig{ID: idgen.New("exp-"), Source: string(sourceHistory), Format: "json", Destination: "file", Target: "kept.json",
		Cursor: time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)}
	if err := os.WriteFile(filepath.Join(dir, "kept.json"), []byte(`[{"id":"1"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.executeExport(ctx, c); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "kept.json")); string(got) != `[{"id":"1"}]` {
		t.Errorf("the incremental file now holds %q", got)
	}
}

// emptyQuestion saves a question no endpoint answers, for a question export.
func (f *softwareRolloutFixture) emptyQuestion(source exportSource) string {
	f.t.Helper()
	if source != sourceQuestion {
		return ""
	}
	q, err := f.st.UpsertSavedQuestion(context.Background(), store.SavedQuestion{ID: idgen.New("sq-"), Name: idgen.New("nobody-"),
		Get: []string{"hostname"}, Where: json.RawMessage(`[{"field":"hostname","op":"equals","value":"nobody-has-this-name"}]`), MatchAll: true, CreatedBy: "test"})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _ = f.st.DeleteSavedQuestion(context.Background(), q.ID) })
	return q.ID
}
