package agent

import (
	"context"
	"io"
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

func TestEvidenceLeavesRoomOnTheDisk(t *testing.T) {
	was := revealDiskFree
	defer func() { revealDiskFree = was }()
	dir := t.TempDir()
	src := filepath.Join(dir, "in")
	big := filepath.Join(src, "big")
	put1450(t, big, "")
	if err := os.Truncate(big, 1<<20); err != nil {
		t.Fatal(err)
	}
	job := proto.EvidenceJob{ID: "ev-12345678", Kind: proto.EvidenceFiles, Paths: []string{big}, MaxBytes: 1 << 30}
	a := &Agent{}
	a.cfg.DataDir = filepath.Join(dir, "agent", "data.db")
	if err := os.MkdirAll(a.evidenceDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	collect := func(job proto.EvidenceJob) error {
		err := a.collectEvidence(context.Background(), &evidenceState{Job: job})
		if _, artifact := a.evidencePaths(job.ID); err != nil {
			for _, p := range []string{artifact, artifact + ".part"} {
				if _, err := os.Lstat(p); err == nil {
					t.Errorf("%s was left behind", p)
				}
			}
		}
		return err
	}
	refused := func(what string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "not enough room") {
			t.Errorf("%s: %v", what, err)
		}
	}
	revealDiskFree = func(string) (uint64, error) { return revealDiskSpare + 1<<10, nil }
	refused("one file", collect(job))
	revealDiskFree = func(string) (uint64, error) { return revealDiskSpare - 1, nil }
	for _, kind := range []string{proto.EvidenceTriage, proto.EvidenceDirectory} {
		j := job
		j.Kind, j.Paths = kind, []string{src}
		refused(kind, collect(j))
	}
	// Room at the start, and none after some of it was written.
	looks := 0
	revealDiskFree = func(string) (uint64, error) {
		if looks++; looks > 3 {
			return 0, nil
		}
		return 1 << 40, nil
	}
	w := &evidenceWriter{to: io.Discard, dst: big}
	var err error
	for n := 0; n < 100 && err == nil; n++ {
		_, err = w.Write(make([]byte, 1<<20))
	}
	refused("a growing archive", err)

	revealDiskFree = func(string) (uint64, error) { return 0, os.ErrInvalid }
	if err := collect(job); err != nil {
		t.Errorf("an unknown amount of room refused it: %v", err)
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

// A rule may list the places distributions keep a file in; it holds when one
// of them has the line.
func TestRuleOverSeveralPaths(t *testing.T) {
	dir := t.TempDir()
	one, two, gone := filepath.Join(dir, "one"), filepath.Join(dir, "two"), filepath.Join(dir, "gone")
	comma := filepath.Join(dir, "a,b")
	put1450(t, one, "minlen=8\n")
	put1450(t, two, "minlen=14\n")
	put1450(t, comma, "whole\n")
	confs := filepath.Join(dir, "conf.d")
	put1450(t, filepath.Join(confs, "x.conf"), "AllowOverrideList None\n")
	for _, c := range []struct {
		rule      string
		ok, known bool
	}{
		{"f:" + gone + "," + one + "," + two + ` -> n:minlen=(\d+) compare >= 14`, true, true},
		{"f:" + gone + "," + one + ` -> n:minlen=(\d+) compare >= 14`, false, true},
		{"not f:" + gone + "," + two + " -> r:minlen", false, true},
		{"f:" + gone + "," + two, true, true},
		{"f:" + gone + "," + gone + "2", false, true},
		{"f:" + gone + "," + two + " -> weird:x", false, false},
		{"d:" + gone + "," + confs, true, true},
		{"not d:" + gone + "," + confs + ` -> r:\.conf$ -> r:AllowOverrideList`, false, true},
		{"f:" + comma + " -> r:whole", true, true},
		{"f:" + filepath.Join(dir, "x,y"), false, true},
	} {
		if ok, known := evaluateRule(context.Background(), c.rule); ok != c.ok || known != c.known {
			t.Errorf("%s: %v %v, want %v %v", c.rule, ok, known, c.ok, c.known)
		}
	}
}
