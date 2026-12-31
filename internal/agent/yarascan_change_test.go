package agent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// A changed file arrives by its name, which can hold what a pattern gives a
// meaning to. A name nobody expects is what somebody hiding a file picks.
func TestYaraScansAChangedFileByItsName(t *testing.T) {
	names := []string{"job[1]", "a[b", "[!x]"}
	if runtime.GOOS != "windows" {
		names = append(names, "what?", "**", "*")
	}
	dir := t.TempDir()
	rule := proto.YaraRuleSpec{ID: "r1", Name: "evil", Source: `rule evil { strings: $a = "EVIL-MARK" condition: $a }`}
	for _, name := range append(names, "plain") {
		content := "EVIL-MARK"
		if name == "plain" {
			content = "nothing" // what "*" as a pattern would find
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range names {
		path := filepath.Join(dir, name)
		job := proto.YaraScanJob{ScanID: "s", Origin: proto.YaraOriginFileChange, Paths: []string{path}, Rules: []proto.YaraRuleSpec{rule}}
		got := (&Agent{}).runYaraScan(context.Background(), job)
		if got.Error != "" || got.FilesScanned != 1 || len(got.Matches) != 1 || got.Matches[0].Path != path {
			t.Errorf("%s: scanned %d, matches %+v, error %q", name, got.FilesScanned, got.Matches, got.Error)
		}
	}
	// What a person asks for is still a pattern.
	job := proto.YaraScanJob{ScanID: "s", Origin: "manual", Paths: []string{filepath.Join(dir, "job*")}, Rules: []proto.YaraRuleSpec{rule}}
	if got := (&Agent{}).runYaraScan(context.Background(), job); len(got.Matches) != 1 {
		t.Errorf("pattern: %d matches, want 1", len(got.Matches))
	}
}

// One name that is no valid pattern must not cost the other files their scan.
func TestYaraTakesChangedFilesWithAnyName(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("such names are not possible there")
	}
	a := helpAgent(t)
	job := proto.YaraScanJob{ScanID: "s", Origin: proto.YaraOriginFileChange, Paths: []string{"/etc/cron.d/x**y", "/etc/cron.d/job"},
		Rules: []proto.YaraRuleSpec{{ID: "r1", Name: "evil", Source: `rule evil { condition: false }`}}}
	ctx, cancel := context.WithCancel(context.Background())
	res := a.startYaraScan(ctx, &job)
	cancel()
	for a.yaraRunning() {
		time.Sleep(time.Millisecond)
	}
	if !res.OK {
		t.Errorf("refused: %s", res.Error)
	}
	job.Origin = "manual"
	if res := a.startYaraScan(ctx, &job); res.OK {
		t.Error("the same as a pattern was accepted")
	}
}

func (a *Agent) yaraRunning() bool {
	a.yara.mu.Lock()
	defer a.yara.mu.Unlock()
	return a.yara.running != ""
}
