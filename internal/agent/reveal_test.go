package agent

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/reveal"
)

// A directory with the shapes a scan has to get right: a text file with a
// real card number and a fake one, a binary file with a card number in it,
// a file too large to read, a spreadsheet, an excluded directory, and a
// file with the wrong extension.
func TestRevealScanFindsConfirmedMatchesOnly(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("notes.txt", "customer card 4111 1111 1111 1111 paid\nnot a card 4111 1111 1111 1112\nbuild 5500000000000004 done\n")
	write("binary.txt", "prefix\x00\x00 4111 1111 1111 1111")
	write("big.log", strings.Repeat("x", 10000)+" 4111111111111111")
	write("skipme.bin", "4111 1111 1111 1111")
	write("node_modules/secret.txt", "4111 1111 1111 1111")
	write("mail.txt", "reach me at alex@example.com")
	// A spreadsheet: a zip with one XML part.
	xlsx := filepath.Join(dir, "cards.xlsx")
	zf, _ := os.Create(xlsx)
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("xl/worksheets/sheet1.xml")
	w.Write([]byte(`<row><c><v>5500 0000 0000 0004</v></c></row>`))
	zw.Close()
	zf.Close()

	job := proto.RevealJob{ScanID: "s1", RuleID: "r1", Roots: []string{dir}, Patterns: reveal.Builtin(),
		MaxSizeBytes: 4000, Snippets: true}
	patterns, err := reveal.Compile(job.Patterns)
	if err != nil {
		t.Fatal(err)
	}
	var report proto.RevealReport
	scanReveal(context.Background(), job, patterns, nil, &report)

	got := map[string]proto.RevealMatch{}
	for _, m := range report.Matches {
		got[filepath.Base(m.Path)+"|"+m.PatternID] = m
	}
	m, ok := got["notes.txt|credit_card"]
	// Three shapes: a formatted valid card (confirmed), a formatted number
	// that fails Luhn, and a bare valid run with no card word near it.
	if !ok || m.Count != 3 || m.Confirmed != 1 {
		t.Fatalf("notes.txt: want 3 matches, 1 confirmed; got %+v", m)
	}
	if !strings.Contains(m.Snippet, "1111") || strings.Contains(m.Snippet, "4111 1111 1111 1111") {
		t.Errorf("snippet must be masked with the tail kept: %q", m.Snippet)
	}
	if _, ok := got["mail.txt|email"]; !ok {
		t.Error("email not found")
	}
	if _, ok := got["cards.xlsx|credit_card"]; !ok {
		t.Error("the spreadsheet's card number was not found")
	}
	for _, bad := range []string{"binary.txt|credit_card", "big.log|credit_card", "skipme.bin|credit_card", "secret.txt|credit_card"} {
		if _, ok := got[bad]; ok {
			t.Errorf("%s should not have been scanned", bad)
		}
	}
	if report.FilesMatched != 3 || report.Skipped < 2 {
		t.Errorf("files_matched=%d skipped=%d; %+v", report.FilesMatched, report.Skipped, report)
	}
}

func TestRevealScanBudgets(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 50; i++ {
		os.WriteFile(filepath.Join(dir, "f"+string(rune('a'+i%26))+string(rune('a'+i/26))+".txt"), []byte("4111 1111 1111 1111"), 0o644)
	}
	job := proto.RevealJob{Roots: []string{dir}, Patterns: reveal.Builtin(), MaxFiles: 10}
	patterns, _ := reveal.Compile(job.Patterns)
	var report proto.RevealReport
	scanReveal(context.Background(), job, patterns, nil, &report)
	if !report.Truncated || report.FilesSeen > 10 {
		t.Errorf("file budget not honoured: truncated=%v seen=%d", report.Truncated, report.FilesSeen)
	}
}

func scanWith(t *testing.T, job proto.RevealJob) proto.RevealReport {
	t.Helper()
	patterns, err := reveal.Compile(job.Patterns)
	if err != nil {
		t.Fatal(err)
	}
	var report proto.RevealReport
	scanReveal(context.Background(), job, patterns, nil, &report)
	return report
}

func TestRevealPatternGroups(t *testing.T) {
	dir := t.TempDir()
	put := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	const card, badCard, word = "4111 1111 1111 1111", "4111 1111 1111 1112", "PROJECT-X"
	put("near.txt", word+strings.Repeat("é", 50)+card)
	put("turned.txt", card+strings.Repeat("é", 50)+word)
	put("far.txt", word+strings.Repeat("é", 51)+card)
	put("invalid.txt", word+" "+badCard)
	put("alone.txt", card)
	// The first read ends inside the gap, inside the word and inside the
	// number: nothing may be lost there.
	for name, at := range map[string]int{"gap": len(word) + 20, "word": 4, "card": len(word) + 50 + 7} {
		put("edge-"+name+".txt", strings.Repeat("x", 1<<20-at-1)+" "+word+strings.Repeat("-", 50)+card)
	}
	job := proto.RevealJob{Roots: []string{dir}, Patterns: append(reveal.Builtin(), proto.RevealPattern{ID: "word", Name: "word", Regex: "PROJECT-X"}),
		PatternGroups: []proto.RevealGroup{{Patterns: []string{"credit_card", "word"}, Within: 50}}}
	got := map[string]bool{}
	for _, m := range scanWith(t, job).Matches {
		got[filepath.Base(m.Path)] = true
	}
	for _, name := range []string{"near.txt", "turned.txt", "edge-gap.txt", "edge-word.txt", "edge-card.txt"} {
		if !got[name] {
			t.Errorf("%s was not reported", name)
		}
		delete(got, name)
	}
	if len(got) > 0 {
		t.Errorf("reported as well: %v", got)
	}
	// Either condition is enough when a rule has both kinds.
	job.RequirePairs = []proto.RevealPair{{A: "word", B: "word", Within: 1}}
	if n := scanWith(t, job).FilesMatched; n != 5 {
		t.Errorf("with a pair that never holds: %d files", n)
	}
}

func TestRevealReadsPDF(t *testing.T) {
	dir := t.TempDir()
	put := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stream := "BT /F1 12 Tf 72 700 Td (card 4111 1111 ) Tj (1111 1111) Tj ET"
	page := "%PDF-1.4\n1 0 obj\n<</Type/Page/Contents 2 0 R/Resources<</Font<</F1 3 0 R>>>>>>\nendobj\n" +
		"2 0 obj\n<</Length " + strconv.Itoa(len(stream)) + ">>\nstream\n" + stream + "\nendstream\nendobj\n" +
		"3 0 obj\n<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>\nendobj\n"
	put("card.pdf", page+"trailer <</Root 1 0 R>>\n%%EOF")
	put("locked.pdf", page+"4 0 obj\n<</Filter/Standard/V 1>>\nendobj\ntrailer <</Root 1 0 R/Encrypt 4 0 R>>\n%%EOF")
	put("image.pdf", strings.Replace(page, stream, strings.Repeat(" ", len(stream)), 1)+"trailer <</Root 1 0 R>>\n%%EOF")
	put("broken.pdf", "4111 1111 1111 1111")
	put("locked.docx", "\xd0\xcf\x11\xe0 not a zip")
	put("note.txt", "nothing")
	report := scanWith(t, proto.RevealJob{Roots: []string{dir}, Patterns: reveal.Builtin()})
	if len(report.Matches) != 1 || filepath.Base(report.Matches[0].Path) != "card.pdf" || report.Matches[0].Confirmed != 1 {
		t.Fatalf("%+v", report.Matches)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "card.pdf"))
	if report.Matches[0].SHA256 != revealSum(raw) {
		t.Error("the hash is not of the file")
	}
	if report.FilesScanned != 2 || report.Skipped != 4 || report.Unreadable != 4 {
		t.Errorf("scanned %d, skipped %d, unreadable %d; an unreadable document must not count as searched", report.FilesScanned, report.Skipped, report.Unreadable)
	}
}
