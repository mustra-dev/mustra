package agent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

func globTree(t *testing.T, files ...string) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		writeFile(t, filepath.Join(root, filepath.FromSlash(f)), f)
	}
	return root
}

func findAll(t *testing.T, w *evidenceWalk, root, pattern string) []string {
	t.Helper()
	files, err := w.find(filepath.Join(root, filepath.FromSlash(pattern)))
	if err != nil {
		t.Fatalf("%s: %v", pattern, err)
	}
	var out []string
	for _, f := range files {
		rel, _ := filepath.Rel(root, f)
		out = append(out, filepath.ToSlash(rel))
	}
	slices.Sort(out)
	return out
}

func TestRecursivePatterns(t *testing.T) {
	root := globTree(t, "www/a.php", "www/x/b.php", "www/x/y/c.php", "www/x/y/c.txt", "home/ann/dl/one.exe", "home/bob/dl/deep/two.exe", "home/bob/other/three.exe")
	for pattern, want := range map[string][]string{
		"www/**/*.php":     {"www/a.php", "www/x/b.php", "www/x/y/c.php"},
		"www/**":           {"www/a.php", "www/x/b.php", "www/x/y/c.php", "www/x/y/c.txt"},
		"**/y/*.txt":       {"www/x/y/c.txt"},
		"home/*/dl/**":     {"home/ann/dl/one.exe", "home/bob/dl/deep/two.exe"},
		"**/bob/**/*o.exe": {"home/bob/dl/deep/two.exe"},
		"www/**/**/b.php":  {"www/x/b.php"},
		"www/x/**/a.php":   nil,
	} {
		if got := findAll(t, newEvidenceWalk(context.Background(), 0, ""), root, pattern); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", pattern, got, want)
		}
	}
}

func TestRecursivePatternStaysInTheTree(t *testing.T) {
	outside := globTree(t, "secret.txt")
	root := globTree(t, "in/a.txt", "homes/ann/b.txt")
	if os.Symlink(outside, filepath.Join(root, "in", "out")) != nil {
		t.Skip("no permission to make links here")
	}
	_ = os.Symlink(root, filepath.Join(root, "in", "loop"))
	_ = os.Symlink(outside, filepath.Join(root, "homes", "mallory"))
	_ = os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "in", "link.txt"))
	w := newEvidenceWalk(context.Background(), 0, "")
	if got := findAll(t, w, root, "in/**/*.txt"); !slices.Equal(got, []string{"in/a.txt"}) {
		t.Errorf("found %v", got)
	}
	if len(w.skipped) != 1 || filepath.Base(w.skipped[0].Path) != "link.txt" {
		t.Errorf("the matching link was not noted: %+v", w.skipped)
	}
	// A wildcard in front of ** does not follow a link either.
	if got := findAll(t, newEvidenceWalk(context.Background(), 0, ""), root, "homes/*/**"); !slices.Equal(got, []string{"homes/ann/b.txt"}) {
		t.Errorf("found %v", got)
	}
	// The part the operator wrote out may be a link.
	entry := filepath.Join(root, "entry")
	_ = os.Symlink(filepath.Join(root, "in"), entry)
	if files, err := newEvidenceWalk(context.Background(), 0, "").find(filepath.Join(entry, "**", "a.txt")); err != nil || len(files) != 1 {
		t.Errorf("a linked start: %v %v", files, err)
	}
}

func TestRecursivePatternBounds(t *testing.T) {
	root := globTree(t, "a/1", "a/2", "b/3", "b/4", "stage/ev.bin.part")
	dst := filepath.Join(root, "stage", "out.part")
	man := &proto.EvidenceManifest{}
	if _, err := collectFiles(context.Background(), proto.EvidenceJob{Paths: []string{filepath.Join(root, "**")}, MaxBytes: 1 << 20, MaxFiles: 3}, dst, man); err != nil {
		t.Fatal(err)
	}
	if len(man.Files) != 3 || !man.Truncated {
		t.Errorf("%d files, truncated %v", len(man.Files), man.Truncated)
	}
	for _, f := range man.Files {
		if strings.Contains(f.Path, "stage") {
			t.Errorf("collected its own staging folder: %s", f.Path)
		}
	}
	w := newEvidenceWalk(context.Background(), 0, "")
	w.entries = 3
	if got := findAll(t, w, root, "**"); len(got) > 2 || !w.truncated {
		t.Errorf("entry cap: %v, truncated %v", got, w.truncated)
	}
	w = newEvidenceWalk(context.Background(), 0, "")
	w.entries, w.deadline = 257, time.Now().Add(-time.Second)
	if got := findAll(t, w, root, "**"); len(got) != 0 || !w.truncated {
		t.Errorf("time cap: %v, truncated %v", got, w.truncated)
	}
	w = newEvidenceWalk(context.Background(), 0, "")
	w.skipMount = func(p string) bool { return filepath.Base(p) == "b" }
	if got := findAll(t, w, root, "a/../**/[34]"); len(got) != 0 {
		t.Errorf("entered a skipped filesystem: %v", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := newEvidenceWalk(ctx, 0, "").find(filepath.Join(root, "**")); err == nil {
		t.Error("a cancelled search went on")
	}
}

func TestManyStarsMatchQuickly(t *testing.T) {
	var segs, parts []string
	for range 200 {
		segs = append(segs, "**", "a")
		parts = append(parts, "a", "a")
	}
	start := time.Now()
	if matchEvidenceSegments(append(segs, "b"), parts) {
		t.Error("matched")
	}
	if d := time.Since(start); d > time.Second {
		t.Errorf("took %s", d)
	}
}

func TestBadRecursivePatternIsReported(t *testing.T) {
	bad := "/var/www/a**b/*.php"
	if runtime.GOOS == "windows" {
		bad = `C:\www\a**b\*.php`
	}
	_, skipped := expandEvidencePaths([]string{bad}, newEvidenceWalk(context.Background(), 0, ""))
	if len(skipped) != 1 || !strings.Contains(skipped[0].Reason, "whole folders") {
		t.Errorf("skipped %+v", skipped)
	}
}

// A file whose name reads as a pattern is collected by its name, as it is.
func TestCollectFileWithBracketsInItsName(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "report[1].pdf")
	for p, content := range map[string]string{name: "wanted", filepath.Join(dir, "report1.pdf"): "another"} {
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	dst := filepath.Join(t.TempDir(), "out")
	var man proto.EvidenceManifest
	if _, err := collectFiles(context.Background(), proto.EvidenceJob{Paths: []string{name}, MaxBytes: 1 << 20, MaxFiles: 10}, dst, &man); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "wanted" || len(man.Files) != 1 || man.Files[0].Path != name {
		t.Errorf("collected %q (%v), %+v", got, err, man)
	}
}
