package agent

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"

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

func utf16File(s string, big bool) string {
	b := []byte{0xff, 0xfe}
	if big {
		b = []byte{0xfe, 0xff}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		if big {
			b = append(b, byte(u>>8), byte(u))
		} else {
			b = append(b, byte(u), byte(u>>8))
		}
	}
	return string(b)
}

func TestRevealReadsUTF16(t *testing.T) {
	dir := t.TempDir()
	put1450(t, filepath.Join(dir, "big.txt"), utf16File("é card "+testCard, true))
	put1450(t, filepath.Join(dir, "little.csv"), utf16File("é card "+testCard, false))
	put1450(t, filepath.Join(dir, "odd.txt"), utf16File(testCard, false)+"x")
	for name, content := range map[string]string{"mark.txt": "\xff\xfe", "half.txt": "\xff\xfe1", "binary.txt": "\xff\xfe\x00\x00\x00\x00" + testCard, "utf32.txt": "\xff\xfe\x00\x004\x00\x00\x00"} {
		put1450(t, filepath.Join(dir, name), content)
	}
	want := []string{filepath.Join(dir, "big.txt"), filepath.Join(dir, "little.csv"), filepath.Join(dir, "odd.txt")}
	if got := revealPaths(t, proto.RevealJob{Roots: []string{dir}}); !slices.Equal(got, want) {
		t.Errorf("found %v, want %v", got, want)
	}
}

func FuzzRevealUTF8(f *testing.F) {
	f.Add([]byte("\xff\xfea\x00"))
	f.Add([]byte("\xfe\xff\xd8\x00"))
	f.Fuzz(func(t *testing.T, data []byte) { revealUTF8(data) })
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
