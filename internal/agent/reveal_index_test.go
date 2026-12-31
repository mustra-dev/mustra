package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/reveal"
)

const testCard = "4111 1111 1111 1111"

// indexFixture is a folder with every kind of file a scan tells apart, and an
// index beside it.
type indexFixture struct {
	t    *testing.T
	root string
	ix   *revealIndex
}

func newIndexFixture(t *testing.T) *indexFixture {
	t.Helper()
	if !canQuarantine(t) {
		t.Skip("the index's folder belongs to Administrators, as the quarantine does")
	}
	settle := revealSettle
	revealSettle = 0
	t.Cleanup(func() { revealSettle = settle })
	base := t.TempDir()
	f := &indexFixture{t: t, root: filepath.Join(base, "files"), ix: &revealIndex{dir: filepath.Join(base, "state"), logger: slog.New(slog.DiscardHandler)}}
	f.put("card.txt", "card "+testCard+" paid by alex@example.com")
	f.put("sub/clean.txt", "nothing here")
	f.put("sub/also-clean.csv", "a,b,c")
	f.put("binary.log", "\x00\x01 "+testCard)
	f.put("empty.txt", "")
	f.put("other.bin", testCard)
	f.put("damaged.docx", "not a zip")
	f.put("damaged.pdf", "not a pdf")
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.Create("word/document.xml")
	_, _ = io.WriteString(w, "<t>"+testCard+"</t>")
	zw.Close()
	f.put("letter.docx", b.String())
	if fi, err := os.Open(f.path("card.txt")); err != nil {
		t.Fatal(err)
	} else {
		_, _, ok := revealOpenState(fi)
		fi.Close()
		if !ok {
			t.Skip("this file system does not keep the times the index relies on")
		}
	}
	return f
}

// indexable is how many files of the fixture a scan of the default types reads.
const indexable = 7

func (f *indexFixture) path(name string) string {
	return filepath.Join(f.root, filepath.FromSlash(name))
}

func (f *indexFixture) put(name, content string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(f.path(name)), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(f.path(name), []byte(content), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *indexFixture) job() proto.RevealJob {
	return proto.RevealJob{RuleID: "rvl-1", Roots: []string{f.root}, Patterns: reveal.Builtin(), Snippets: true}
}

func (f *indexFixture) scan(job proto.RevealJob) proto.RevealReport {
	f.t.Helper()
	return f.scanCtx(context.Background(), job)
}

func (f *indexFixture) scanCtx(ctx context.Context, job proto.RevealJob) proto.RevealReport {
	a := &Agent{agentID: "a", logger: slog.New(slog.DiscardHandler), revealIndex: f.ix}
	report, err := a.revealReport(ctx, job)
	if err != nil {
		f.t.Error(err)
	}
	return report
}

// same fails unless the report says what a scan without an index says, and
// read exactly that many files.
func (f *indexFixture) same(what string, job proto.RevealJob, got proto.RevealReport, read int) {
	f.t.Helper()
	patterns, err := reveal.Compile(job.Patterns)
	if err != nil {
		f.t.Fatal(err)
	}
	var want proto.RevealReport
	scanReveal(context.Background(), job, patterns, nil, &want)
	if !reflect.DeepEqual(got.Matches, want.Matches) && len(got.Matches)+len(want.Matches) > 0 {
		f.t.Errorf("%s: matches\n%+v\nwant\n%+v", what, got.Matches, want.Matches)
	}
	counts := func(r proto.RevealReport) [6]int {
		return [6]int{r.FilesSeen, r.FilesScanned, r.FilesMatched, r.Skipped, r.Unreadable, r.FilesRead + r.FromIndex}
	}
	if counts(got) != counts(want) || got.Truncated != want.Truncated {
		f.t.Errorf("%s: counts %v, want %v", what, counts(got), counts(want))
	}
	if got.FilesRead != read {
		f.t.Errorf("%s: read %d files, want %d", what, got.FilesRead, read)
	}
}

func TestRevealIndexRescanReadsNothing(t *testing.T) {
	f := newIndexFixture(t)
	for _, job := range []proto.RevealJob{
		f.job(),
		{RuleID: "rvl-min", Roots: []string{f.root}, Patterns: reveal.Builtin(), MinMatches: 2},
		{RuleID: "rvl-near", Roots: []string{f.root}, Patterns: reveal.Builtin(), Snippets: true, PatternGroups: []proto.RevealGroup{{Patterns: []string{"credit_card", "email"}, Within: 50}}},
	} {
		// Each rule searches for itself. A binary file is one for all rules.
		read := indexable
		if job.RuleID != "rvl-1" {
			read--
		}
		f.same("first", job, f.scan(job), read)
		f.same("again", job, f.scan(job), 0)
	}
	job := f.job()
	job.Full = true
	f.same("full", job, f.scan(job), indexable)
	f.same("after a full scan", f.job(), f.scan(f.job()), 0)
}

func TestRevealIndexNoticesChanges(t *testing.T) {
	f := newIndexFixture(t)
	f.scan(f.job())

	// The same size, and the date put back: only the change time tells.
	name := f.path("sub/clean.txt")
	before, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	f.put("sub/clean.txt", "a@bcdef.com ")
	if err := os.Chtimes(name, before.ModTime(), before.ModTime()); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.Stat(name); after.Size() != before.Size() || !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("the test did not hide the change")
	}
	report := f.scan(f.job())
	f.same("a hidden change", f.job(), report, 1)
	if !slices.ContainsFunc(report.Matches, func(m proto.RevealMatch) bool { return m.Path == name }) {
		t.Error("the changed file was not found")
	}

	// Another file under the name of a known one, as old as that.
	f.put("new", "nothing but "+testCard)
	if err := os.Rename(f.path("new"), f.path("sub/also-clean.csv")); err != nil {
		t.Fatal(err)
	}
	f.same("a replaced file", f.job(), f.scan(f.job()), 1)
	f.put("card.txt", "no longer")
	f.same("a cleaned file", f.job(), f.scan(f.job()), 1)
	if err := os.Remove(f.path("letter.docx")); err != nil {
		t.Fatal(err)
	}
	f.same("a deleted file", f.job(), f.scan(f.job()), 0)
}

func TestRevealIndexWaitsForAFileToSettle(t *testing.T) {
	f := newIndexFixture(t)
	revealSettle = time.Minute
	f.scan(f.job())
	f.same("files written a moment ago", f.job(), f.scan(f.job()), indexable)
}

// What changes makes unknown what depends on it, and nothing else.
func TestRevealIndexInvalidation(t *testing.T) {
	f := newIndexFixture(t)
	other := f.job()
	other.RuleID = "rvl-2"
	f.scan(f.job())
	f.scan(other)

	edited := f.job()
	edited.Patterns = edited.Patterns[:3]
	f.same("an edited rule", edited, f.scan(edited), indexable-1) // the binary file stays one
	f.same("the other rule", other, f.scan(other), 0)
	moved := edited
	moved.Roots = []string{filepath.Join(f.root, "sub")}
	f.same("the same rule in fewer folders", moved, f.scan(moved), 0)

	kept := revealKindVersions
	defer func() { revealKindVersions = kept }()
	revealKindVersions[revealKindOffice]++
	f.same("a new office reader", other, f.scan(other), 2)
	revealKindVersions[revealKindPDF]++
	f.same("a new PDF reader", other, f.scan(other), 1)
	f.same("nothing new", other, f.scan(other), 0)
}

func TestRevealIndexForgetsWhatIsGone(t *testing.T) {
	f := newIndexFixture(t)
	files := func() (n int) {
		d, err := readRevealIndex(f.ix.path(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return len(d.byKey)
	}
	f.scan(f.job())
	if n := files(); n != indexable {
		t.Fatalf("%d files", n)
	}
	for _, name := range []string{"card.txt", "damaged.pdf"} {
		if err := os.Remove(f.path(name)); err != nil {
			t.Fatal(err)
		}
	}
	// A scan that did not look everywhere says nothing about the rest.
	job := f.job()
	job.MaxFiles = 1
	if !f.scan(job).Truncated || files() != indexable {
		t.Errorf("after a scan cut short: %d files", files())
	}
	f.scan(f.job())
	if n := files(); n != indexable-2 {
		t.Errorf("after a whole one: %d files", n)
	}
	raw, _ := os.ReadFile(f.ix.path())
	d, err := decodeRevealIndex(raw[:len(raw)-sha256.Size], time.Now().AddDate(0, 0, revealIndexKeepDays+2))
	if err != nil || len(d.byKey) != 0 {
		t.Errorf("after %d days: %d files, %v", revealIndexKeepDays+2, len(d.byKey), err)
	}
}

func TestRevealIndexSurvivesDamage(t *testing.T) {
	f := newIndexFixture(t)
	f.scan(f.job())
	good, err := os.ReadFile(f.ix.path())
	if err != nil {
		t.Fatal(err)
	}
	flipped := bytes.Clone(good)
	flipped[len(flipped)/2] ^= 1
	for name, raw := range map[string][]byte{
		"empty": {}, "cut off": good[:len(good)/2], "one bit": flipped, "something else": []byte(strings.Repeat("x", 5000)), "longer": append(bytes.Clone(good), 0),
	} {
		if err := os.WriteFile(f.ix.path(), raw, 0o600); err != nil {
			t.Fatal(err)
		}
		f.same(name, f.job(), f.scan(f.job()), indexable)
		f.same(name+", rebuilt", f.job(), f.scan(f.job()), 0)
	}
	// A folder in its place cannot be read or replaced; the scan still works.
	if err := os.Remove(f.ix.path()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(f.ix.path(), "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	f.same("a folder", f.job(), f.scan(f.job()), indexable)
	// What a write that was cut off left is cleaned up.
	if err := os.RemoveAll(f.ix.path()); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.ix.dir, ".index.123"), []byte("half"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.scan(f.job())
	if entries, _ := os.ReadDir(f.ix.dir); len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
}

func TestRevealIndexHoldsNoNamesAndNoText(t *testing.T) {
	f := newIndexFixture(t)
	f.put("salaries-of-alice.txt", "unremarkable prose about alice; card "+testCard+strings.Repeat(" and more prose", 20))
	job := f.job()
	job.RuleName = "looking for salaries"
	f.scan(job)
	quick := proto.RevealJob{RuleID: proto.RevealQuickPrefix + "1", Roots: []string{f.root}, Snippets: true,
		Patterns: []proto.RevealPattern{{ID: "quick", Name: "unremarkable", Regex: "unremarkable"}}}
	if r := f.scan(quick); len(r.Matches) != 1 {
		t.Fatalf("quick search: %+v", r)
	}
	if r := f.scan(quick); r.FromIndex != 1 { // the binary file
		t.Errorf("a quick search answered from the index: %+v", r)
	}
	raw, err := os.ReadFile(f.ix.path())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{testCard, "salaries", "alice.txt", "unremarkable", "and more prose and more prose and", "alex@example.com", filepath.Base(f.root) + string(filepath.Separator)} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("the index holds %q", secret)
		}
	}
	if runtime.GOOS != "windows" {
		for path, want := range map[string]os.FileMode{f.ix.path(): 0o600, f.ix.dir: 0o700} {
			if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
				t.Errorf("%s: %v %v", path, fi.Mode(), err)
			}
		}
	}
}

func TestRevealHashSearch(t *testing.T) {
	f := newIndexFixture(t)
	hash := func(name string) string {
		raw, err := os.ReadFile(f.path(name))
		if err != nil {
			t.Fatal(err)
		}
		return hexSum(sha256.Sum256(raw))
	}
	job := proto.RevealJob{RuleID: proto.RevealQuickPrefix + "1", Roots: []string{f.root}, Patterns: []proto.RevealPattern{
		{ID: "quick-1", Regex: hash("card.txt"), Validate: reveal.FileHash}, {ID: "quick-2", Regex: hash("other.bin"), Validate: reveal.FileHash},
		{ID: "quick-3", Regex: strings.Repeat("0", 64), Validate: reveal.FileHash}}}
	f.scan(f.job())
	check := func(what string, r proto.RevealReport, read, index int) {
		t.Helper()
		got := map[string]string{}
		for _, m := range r.Matches {
			got[m.PatternID] = filepath.Base(m.Path)
		}
		if !reflect.DeepEqual(got, map[string]string{"quick-1": "card.txt", "quick-2": "other.bin"}) || r.FilesRead != read || r.FromIndex != index {
			t.Errorf("%s: %v, read %d, from the index %d", what, got, r.FilesRead, r.FromIndex)
		}
	}
	// Known from the scan of a rule: all but the one that is no text file.
	check("first", f.scan(job), 1, indexable)
	check("again", f.scan(job), 0, indexable+1)
	job.Full = true
	check("full", f.scan(job), indexable+1, 0)
	job.Full = false
	f.put("card.txt", "changed")
	if r := f.scan(job); len(r.Matches) != 1 || r.FilesRead != 1 {
		t.Errorf("after a change: %+v", r)
	}
	f.same("the rule after a hash search", f.job(), f.scan(f.job()), 1)

	// A file larger than a rule reads is compared when the search asks for it,
	// and remembered like any other.
	f.put("large.iso", strings.Repeat("mustra", revealReadCap/3))
	job.Patterns = []proto.RevealPattern{{ID: "quick-1", Regex: hash("large.iso"), Validate: reveal.FileHash}}
	job.MaxSizeBytes = revealReadCap
	if r := f.scan(job); len(r.Matches) != 0 || r.Truncated {
		t.Errorf("compared a file over the limit: %+v", r)
	}
	job.MaxSizeBytes = 64 << 20
	for i, read := range []int{1, 0} {
		if r := f.scan(job); len(r.Matches) != 1 || r.Matches[0].Path != f.path("large.iso") || r.FilesRead != read || r.Truncated {
			t.Errorf("large file, search %d: %+v", i+1, r)
		}
	}
	os.Remove(f.path("large.iso"))

	for _, bad := range [][]proto.RevealPattern{
		{{ID: "a", Regex: "abc", Validate: reveal.FileHash}},
		{{ID: "a", Regex: hash("card.txt"), Validate: reveal.FileHash}, {ID: "b", Regex: "x"}},
		{{ID: "b", Regex: "x"}, {ID: "a", Regex: hash("card.txt"), Validate: reveal.FileHash}},
	} {
		if _, err := reveal.Compile(bad); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
}

// A document whose reading was cut short is not known to be unreadable.
func TestRevealIndexKeepsOnlyFinalResults(t *testing.T) {
	f := newIndexFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	buf := make([]byte, 0, 1<<20)
	name := f.path("damaged.pdf")
	if doc := revealRead(ctx, name, "pdf", revealReadCap, &buf); doc.final || !doc.steady {
		t.Fatalf("%+v", doc)
	}
	s := f.ix.begin(f.job(), true)
	s.store(name, revealKindPDF, revealRead(ctx, name, "pdf", revealReadCap, &buf), nil)
	s.end(false)
	f.same("after a cancelled scan", f.job(), f.scan(f.job()), indexable)
}

func TestRevealIndexRemoval(t *testing.T) {
	f := newIndexFixture(t)
	f.scan(f.job())
	a := &Agent{revealIndex: f.ix}
	if !f.ix.exists() || !a.removeRevealIndex().OK || f.ix.exists() {
		t.Error("the index was not removed")
	}
	// During a scan it goes when the scan ends.
	s := f.ix.begin(f.job(), true)
	f.scan(f.job())
	if err := f.ix.remove(); err != nil {
		t.Fatal(err)
	}
	s.end(true)
	if _, err := os.Stat(f.ix.dir); err == nil {
		t.Error("a scan brought the index back")
	}
	f.scan(f.job())
	if !f.ix.exists() {
		t.Error("a later scan has no index")
	}
	f.ix.expire(time.Now().AddDate(0, 0, revealIndexKeepDays-1))
	if !f.ix.exists() {
		t.Error("expired too soon")
	}
	f.ix.expire(time.Now().AddDate(0, 0, revealIndexKeepDays+1))
	if f.ix.exists() {
		t.Error("not expired")
	}
	(&revealIndex{}).expire(time.Now())
	if err := (*revealIndex)(nil).remove(); err != nil {
		t.Error(err)
	}
}

func TestRevealIndexLimits(t *testing.T) {
	f := newIndexFixture(t)
	for i := range revealIndexMaxRules + 1 {
		job := f.job()
		job.RuleID = fmt.Sprint("rvl-", i)
		f.scan(job)
	}
	last, first := f.job(), f.job()
	last.RuleID, first.RuleID = fmt.Sprint("rvl-", revealIndexMaxRules), "rvl-0"
	f.same("the newest rule", last, f.scan(last), 0)
	f.same("the one that made way", first, f.scan(first), indexable-1)

	// A full index: files known only by hash make way, others do not.
	d := newRevealIndexData()
	for i := range revealIndexMaxFiles {
		at, ok := d.place()
		if !ok {
			t.Fatal("full too early")
		}
		r := revealRecord{key: short([]byte(fmt.Sprint(i))), rules: 1, seen: revealDay(time.Now())}
		if i == 7 {
			r.rules = 0
		}
		d.files[at], d.byKey[r.key] = r, at
	}
	d.slots[0].used = revealDay(time.Now())
	d.unclean[revealAt{3, 0}] = revealOutcome{found: []revealFound{{snippet: "x"}}}
	if at, ok := d.place(); !ok || at != 7 {
		t.Errorf("place %d, %v", at, ok)
	}
	if _, ok := d.place(); ok {
		t.Error("the index grew past its limit")
	}
	raw := d.encode()
	if max := 24 << 20; len(raw)+revealIndexMaxFindings > max {
		t.Errorf("a full index takes %d bytes", len(raw))
	}
	back, err := decodeRevealIndex(raw[:len(raw)-sha256.Size], time.Now())
	if err != nil || len(back.files) != revealIndexMaxFiles || back.unclean[revealAt{3, 0}].found[0].snippet != "x" {
		t.Errorf("read back: %v", err)
	}
}

func TestRevealIndexConcurrentScans(t *testing.T) {
	f := newIndexFixture(t)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			job := f.job()
			job.RuleID = fmt.Sprint("rvl-", i%4)
			for range 5 {
				if r := f.scanCtx(context.Background(), job); r.FilesMatched != 2 || r.FilesRead+r.FromIndex != indexable {
					t.Errorf("%+v", r)
				}
			}
		})
	}
	wg.Wait()
	f.same("afterwards", f.job(), f.scan(f.job()), 0)
}

// The index trusts these versions to say that the code still comes to the same
// results. When this fails: if a file can now come to another text or another
// result, raise that version in reveal_index.go. Then put the new hash here.
func TestRevealIndexVersions(t *testing.T) {
	section := func(file, from, to string) []byte {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		_, rest, ok := strings.Cut(strings.ReplaceAll(string(raw), "\r", ""), from)
		part, _, ok2 := strings.Cut(rest, to)
		if !ok || !ok2 {
			t.Fatalf("%s has no section from %q to %q", file, from, to)
		}
		return []byte(part)
	}
	whole := func(pattern string) (all []byte) {
		names, _ := filepath.Glob(pattern)
		for _, name := range names {
			if !strings.HasSuffix(name, "_test.go") {
				raw, err := os.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				all = append(all, strings.ReplaceAll(string(raw), "\r", "")...)
			}
		}
		return all
	}
	for name, c := range map[string]struct {
		code    []byte
		version int
		want    string
	}{
		"revealTextVersion":   {append(section("reveal.go", "func revealRead(", "\n}\n"), section("reveal.go", "func revealUTF8(", "\n}\n")...), revealTextVersion, "2 6467945a5593324f"},
		"revealOfficeVersion": {section("reveal.go", "func revealOfficeText(", "\n}\n"), revealOfficeVersion, "1 00e3a67c176d2e3a"},
		"revealPDFVersion":    {whole("../pdftext/*.go"), revealPDFVersion, "1 9b217907d3e59069"},
		"revealSearchVersion": {append(whole("../reveal/*.go"), section("reveal.go", "func searchReveal(", "\n}\n")...), revealSearchVersion, "1 d405e460862362ba"},
	} {
		sum := sha256.Sum256(c.code)
		if got := fmt.Sprint(c.version, " ", hex.EncodeToString(sum[:8])); got != c.want {
			t.Errorf("the code behind %s changed: %q, was %q", name, got, c.want)
		}
	}
}

func FuzzRevealIndex(f *testing.F) {
	d := newRevealIndexData()
	day := revealDay(time.Now())
	d.slots[2] = revealRuleSlot{used: day}
	d.files = []revealRecord{{key: [16]byte{1}, rules: 4, seen: day}, {key: [16]byte{2}, kind: revealKindPDF, seen: day}}
	d.unclean[revealAt{0, 2}] = revealOutcome{ok: true, found: []revealFound{{pattern: 1, count: 2, confirmed: 1, snippet: "****"}}}
	raw := d.encode()
	f.Add(raw[:len(raw)-sha256.Size])
	f.Add([]byte(revealIndexMagic))
	f.Fuzz(func(t *testing.T, body []byte) {
		d, err := decodeRevealIndex(body, time.Now())
		if err != nil {
			return
		}
		// Whatever is accepted can be used and written again.
		for i := range d.files {
			d.clearFile(int32(i))
		}
		if _, err := decodeRevealIndex(d.encode()[:len(d.encode())-sha256.Size], time.Now()); err != nil {
			t.Errorf("not readable after writing: %v", err)
		}
	})
}
