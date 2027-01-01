package server

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

func TestFileExportsStayInExportDir(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MUSTRA_EXPORT_DIR", dir)
	outside := filepath.Join(t.TempDir(), "victim.csv")
	for _, target := range []string{outside, "/etc/cron.d/x.csv", "../x.csv", "a/../../x.csv", filepath.Join(dir, "..", "x.csv")} {
		if err := deliverFileAs(store.ExportConfig{Target: target, Source: "agents"}, []byte("x"), "csv"); err == nil {
			t.Errorf("target %q accepted", target)
		}
	}
	if _, err := os.Stat(outside); err == nil {
		t.Fatal("a file was written outside the export directory")
	}
	// A symlink inside the directory cannot lead out of it.
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := deliverFileAs(store.ExportConfig{Target: "link/x.csv", Source: "agents"}, []byte("x"), "csv"); err == nil {
		t.Error("a write through a symlink out of the export directory was accepted")
	}
	for _, target := range []string{"reports/", "fixed.csv", ".", "reports/..", filepath.Join(dir, "abs") + "/", dir} {
		if err := deliverFileAs(store.ExportConfig{Target: target, Source: "agents"}, []byte("x"), "csv"); err != nil {
			t.Errorf("target %q refused: %v", target, err)
		}
	}
}

// An incremental export sends each row once, so a file with a fixed name that
// each run wrote anew lost the rows of every run before.
func TestIncrementalExportAddsToItsFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MUSTRA_EXPORT_DIR", dir)
	rows := func(ids ...string) []map[string]any {
		var out []map[string]any
		for _, id := range ids {
			out = append(out, map[string]any{"id": id, "what": "a \"b\",\nc"})
		}
		return out
	}
	for _, format := range []string{"json", "ndjson", "csv", "cef", "syslog"} {
		t.Run(format, func(t *testing.T) {
			cfg := store.ExportConfig{Format: format, Target: "fixed." + format, Source: "history"}
			file := filepath.Join(dir, cfg.Target)
			send := func(ids ...string) error {
				t.Helper()
				body, _, err := formatRows(format, rows(ids...), cfg)
				if err != nil {
					t.Fatal(err)
				}
				return deliverFile(cfg, body)
			}
			check := func(want string) {
				t.Helper()
				raw, err := os.ReadFile(file)
				if err != nil {
					t.Fatal(err)
				}
				got := ""
				switch format {
				case "json":
					var all []map[string]any
					if err := json.Unmarshal(raw, &all); err != nil {
						t.Fatalf("no longer JSON: %v\n%s", err, raw)
					}
					for _, r := range all {
						got += r["id"].(string)
					}
				case "csv":
					all, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
					if err != nil {
						t.Fatalf("no longer CSV: %v\n%s", err, raw)
					}
					for _, r := range all[1:] {
						got += r[0]
					}
				default:
					for line := range strings.Lines(string(raw)) {
						for _, id := range []string{"A", "B", "C", "D", "E"} {
							if strings.Contains(line, `"id":"`+id) || strings.Contains(line, "id="+id) {
								got += id
							}
						}
					}
				}
				if got != want {
					t.Errorf("the file holds %q, want %q:\n%s", got, want, raw)
				}
			}
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			must(os.WriteFile(file, []byte("from something else"), 0o600))
			must(send("A")) // the first run has everything
			cfg.Cursor = "2026-01-01T00:00:00Z"
			must(send("B", "C"))
			must(send("D"))
			check("ABCD")
			must(os.Truncate(file, 0)) // collected
			must(send("E"))
			check("E")
			must(os.Remove(file))
			must(send("A"))
			check("A")

			// A file of another format is not ours to add to.
			must(os.WriteFile(file, []byte("other,columns\n1,2\n"), 0o600))
			if err := send("B"); err == nil {
				t.Error("rows were added to a file of something else")
			}
			if raw, _ := os.ReadFile(file); string(raw) != "other,columns\n1,2\n" {
				t.Errorf("the refused file changed: %s", raw)
			}
		})
	}
}

// Reports due at the same time are written within the same second, which is
// all their names told apart.
func TestFilesOfTheSameSecondAreKept(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MUSTRA_EXPORT_DIR", dir)
	for i := range 20 {
		if err := deliverFileAs(store.ExportConfig{Target: "reports/", Source: "report"}, []byte{byte('a' + i)}, "html"); err != nil {
			t.Fatal(err)
		}
	}
	files, err := filepath.Glob(filepath.Join(dir, "reports", "*.html"))
	if err != nil || len(files) != 20 {
		t.Errorf("20 reports left %d files: %v", len(files), err)
	}
}
