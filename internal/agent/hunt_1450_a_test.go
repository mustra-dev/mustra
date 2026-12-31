package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/reveal"
)

func put1450(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func linkedFolder(t *testing.T, name, content string) (link string) {
	t.Helper()
	base := t.TempDir()
	put1450(t, filepath.Join(base, "elsewhere", name), content)
	link = filepath.Join(base, "link")
	if err := os.Symlink(filepath.Join(base, "elsewhere"), link); err != nil {
		t.Skip(err)
	}
	// One further down is not followed, or a scan could be led anywhere.
	put1450(t, filepath.Join(base, "outside", name), content)
	if err := os.Symlink(filepath.Join(base, "outside"), filepath.Join(base, "elsewhere", "away")); err != nil {
		t.Skip(err)
	}
	return link
}

func revealPaths(t *testing.T, job proto.RevealJob) []string {
	t.Helper()
	job.Patterns = reveal.Builtin()
	var paths []string
	for _, m := range scanWith(t, job).Matches {
		paths = append(paths, m.Path)
	}
	return paths
}

func TestRevealLooksIntoAFolderThatIsALink(t *testing.T) {
	link := linkedFolder(t, "card.txt", testCard)
	if got, want := revealPaths(t, proto.RevealJob{Roots: []string{link}}), []string{filepath.Join(link, "card.txt")}; !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
}

func TestEvidenceOfADirectoryThatIsALink(t *testing.T) {
	link := linkedFolder(t, "note.txt", "x")
	dst, man := filepath.Join(t.TempDir(), "out"), &proto.EvidenceManifest{}
	name, err := collectDirectoryEvidence(context.Background(), proto.EvidenceJob{Paths: []string{link}, MaxBytes: 1 << 20}, dst, man)
	if err != nil {
		t.Fatal(err)
	}
	if len(man.Files) != 1 || man.Files[0].Path != filepath.Join(link, "note.txt") || name != "link.zip" {
		t.Errorf("collected %+v as %s", man.Files, name)
	}
}

func TestSBOMOfAFolderThatIsALink(t *testing.T) {
	link := linkedFolder(t, "node_modules/left-pad/package.json", `{"name":"left-pad","version":"1.3.0"}`)
	rep := scanSBOM(context.Background(), sbomConfig{Roots: []string{link}}, defaultSBOMLimits)
	if len(rep.Components) != 1 || !strings.HasPrefix(rep.Components[0].Path, link) {
		t.Errorf("components: %+v", rep.Components)
	}
}

func TestRevealExcludesWholeFolderNames(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{"data/a.txt", "data/deep/b.txt", "database/c.txt"} {
		put1450(t, filepath.Join(dir, f), testCard)
	}
	for _, exclude := range []string{filepath.Join(dir, "data"), filepath.Join(dir, "data") + string(filepath.Separator)} {
		if got, want := revealPaths(t, proto.RevealJob{Roots: []string{dir}, Exclude: []string{exclude}}), []string{filepath.Join(dir, "database", "c.txt")}; !slices.Equal(got, want) {
			t.Errorf("without %s: found %v, want %v", exclude, got, want)
		}
	}
}

func TestYaraLooksIntoANamedFolderThatIsALink(t *testing.T) {
	link := linkedFolder(t, "bad.txt", "EVILMARK")
	job := proto.YaraScanJob{ScanID: "y", Rules: []proto.YaraRuleSpec{{ID: "r", Name: "r", Source: "rule r { strings: $a = \"EVILMARK\" condition: $a }"}}}
	scan := func(origin string, path string) []string {
		job.Origin, job.Paths = origin, []string{path}
		rules, err := compileYaraJob(job)
		if err != nil {
			t.Fatal(err)
		}
		var report proto.YaraScanReport
		scanYara(context.Background(), job, rules, &report)
		var paths []string
		for _, m := range report.Matches {
			paths = append(paths, m.Path)
		}
		return paths
	}
	if got, want := scan(job.Origin, link), []string{filepath.Join(link, "bad.txt")}; !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
	// Not one a wildcard matched, or that somebody just made.
	if got := scan(job.Origin, link[:len(link)-1]+"?"); got != nil {
		t.Errorf("a wildcard led through a link: %v", got)
	}
	if got := scan(proto.YaraOriginFileChange, link); got != nil {
		t.Errorf("a changed path led through a link: %v", got)
	}
}
