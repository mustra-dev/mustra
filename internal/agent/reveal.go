package agent

import (
	"archive/zip"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/pdftext"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/reveal"
)

// Reveal: a sensitive-data scan on this endpoint.
//
// The rule arrives as a command; the walk happens here; what goes back is
// a report of which files matched which patterns, with masked snippets.
// The file contents never leave the machine, which is the whole design:
// finding out that a spreadsheet of card numbers exists on a workstation
// must not itself copy the card numbers anywhere.
//
// It is budgeted in three ways -- files, time, and matches -- and it
// yields between files, because a scan that pegs a CPU for ten minutes is
// the surest way to get an agent uninstalled.

// Text-like extensions searched when a rule does not say otherwise.
// Documents, data and configuration -- not source code. Code assigns
// variables called password all day long; a rule that wants to search a
// codebase can name the extensions itself.
var revealDefaultExtensions = []string{
	"txt", "csv", "tsv", "log", "json", "xml", "yaml", "yml", "ini", "conf", "cfg", "toml", "env",
	"sql", "eml", "msg", "rtf", "properties", "sh", "ps1", "bat", "pem", "key",
	"docx", "xlsx", "pptx", "odt", "ods", "pdf",
}

// Directories never entered, by name, on any platform: they are large,
// they are not user data, and several of them are not readable anyway.
// The second line is the developer's machine: language caches, build
// trees and vendored source are documentation and test fixtures by the
// gigabyte, and every one of them explains what a private key looks like.
// The third is Windows profile clutter: browser and app caches under
// AppData\Local, which hold numbers by the million and secrets almost
// never; Roaming is kept.
var revealDefaultExclude = []string{
	"proc", "sys", "dev", "run", "snap", "lost+found", "node_modules", ".git", ".svn", ".cache", "__pycache__",
	"site-packages", "dist-packages", "vendor", "mustra-agent", "saltstack", "pkg", "registry", ".cargo", ".rustup", ".npm", ".gradle", ".m2",
	".claude", ".vscode", "pnpm", "docs", "doc", "website", "tests", "test", "testdata", "fixtures", "examples", "staging", "charts", "source", "build",
	"locales", "locale", "i18n", "l10n", "translations",
	"Local", "LocalLow", "Cache", "Caches", "Code Cache", "Temp", "tmp",
	"Windows", "WinSxS", "$Recycle.Bin", "System Volume Information", "Program Files", "Program Files (x86)", "ProgramData",
	"Library", ".Trash", "Applications", "System", "Volumes", "private",
}

// revealReport runs a scan. An error is one in the job's patterns, and is in
// the report as well.
func (a *Agent) revealReport(ctx context.Context, job proto.RevealJob) (proto.RevealReport, error) {
	report := proto.RevealReport{ScanID: job.ScanID, RuleID: job.RuleID, AgentID: a.agentID,
		Started: time.Now().UTC().Format(time.RFC3339), Matches: []proto.RevealMatch{}}
	patterns, err := reveal.Compile(job.Patterns)
	if err != nil {
		report.Error = err.Error()
	} else {
		// A quick search is asked once, and what it looks for can be the
		// sensitive part, so what it finds is not remembered.
		keep := !revealIsQuick(job) && !reveal.HashesOnly(patterns) && len(patterns) <= math.MaxUint16
		index := a.revealIndex.begin(job, keep)
		scanReveal(ctx, job, patterns, index, &report)
		index.end(!report.Truncated)
	}
	report.Finished = time.Now().UTC().Format(time.RFC3339)
	return report, err
}

func (a *Agent) runRevealScan(ctx context.Context, job proto.RevealJob) {
	report, _ := a.revealReport(ctx, job)
	raw, err := json.Marshal(report)
	if err != nil {
		a.logger.Error("marshal reveal report failed", "error", err)
		return
	}
	snap := proto.SensorSnapshot{AgentID: a.agentID, Sensor: proto.SensorReveal, Timestamp: time.Now().UTC(), Data: raw}
	payload, _ := json.Marshal(snap)
	if err := a.pub.Publish(ctx, bnats.AgentSensor(a.agentID, string(proto.SensorReveal)), payload); err != nil {
		a.logger.Error("publish reveal report failed", "error", err)
	}
	a.logger.Info("reveal scan finished", "rule", job.RuleName, "files_scanned", report.FilesScanned,
		"files_matched", report.FilesMatched, "matches", len(report.Matches), "files_read", report.FilesRead, "from_index", report.FromIndex, "truncated", report.Truncated, "error", report.Error)
}

const (
	revealMaxMatches   = 5000
	revealReadCap      = 8 << 20 // never read more than this of one file, whatever the rule says
	revealSnippetChars = 24
	// revealHashCap is the same for a search that compares hashes only: the
	// file is never held in memory.
	revealHashCap = proto.RevealHashMaxMB << 20
)

func revealMaxSize(job proto.RevealJob, hashesOnly bool) int64 {
	most := int64(revealReadCap)
	if hashesOnly {
		most = revealHashCap
	}
	if job.MaxSizeBytes <= 0 || job.MaxSizeBytes > most {
		return most
	}
	return job.MaxSizeBytes
}

// scanReveal walks the job's folders. The walk and its limits are the same
// with an index as without; index only decides whether a file has to be read.
func scanReveal(ctx context.Context, job proto.RevealJob, patterns []reveal.Compiled, index *revealIndexScan, report *proto.RevealReport) {
	maxSize := revealMaxSize(job, reveal.HashesOnly(patterns))
	maxFiles := job.MaxFiles
	if maxFiles <= 0 {
		maxFiles = 100000
	}
	budget := time.Duration(job.TimeBudgetSeconds) * time.Second
	if budget <= 0 {
		budget = 10 * time.Minute
	}
	deadline := time.Now().Add(budget)
	// A search for files by their hash looks at every kind of file unless it
	// names some, and has no use for their text.
	hashes := map[string]uint16{}
	if reveal.HashesOnly(patterns) {
		for i, p := range patterns[:min(len(patterns), math.MaxUint16)] {
			hashes[p.Regex] = uint16(i)
		}
	}
	exts := map[string]bool{}
	for _, e := range job.Extensions {
		exts[strings.ToLower(strings.TrimPrefix(e, "."))] = true
	}
	if len(exts) == 0 && len(hashes) == 0 {
		for _, e := range revealDefaultExtensions {
			exts[e] = true
		}
	}
	const sep = string(filepath.Separator)
	excludeNames := map[string]bool{}
	var excludePrefixes []string
	for _, x := range append(append([]string{}, revealDefaultExclude...), job.Exclude...) {
		if strings.ContainsAny(x, `/\`) {
			excludePrefixes = append(excludePrefixes, strings.ToLower(filepath.Clean(x)))
		} else {
			excludeNames[strings.ToLower(x)] = true
		}
	}
	var since time.Time
	if job.ModifiedWithinDays > 0 {
		since = time.Now().AddDate(0, 0, -job.ModifiedWithinDays)
	}

	// compare checks one file against the hashes searched for.
	compare := func(path, ext string, info fs.FileInfo) {
		known, have := index.lookup(path)
		sum := known.sum
		if have {
			report.FromIndex++
		} else {
			doc := revealHash(ctx, path, maxSize, deadline)
			if !doc.read {
				report.Skipped++
				return
			}
			report.FilesRead++
			index.store(path, revealKind(ext), doc, nil)
			sum = hexSum(doc.sum)
		}
		outcome := revealOutcome{ok: true}
		if at, ok := hashes[sum]; ok {
			outcome.found = []revealFound{{pattern: at, count: 1, confirmed: 1}}
		}
		addRevealOutcome(report, patterns, path, info, sum, outcome)
	}
	// Large files wait until every other file has been compared: a folder of
	// disk images must not use up the time for the rest.
	type revealLarge struct {
		path, ext string
		info      fs.FileInfo
	}
	var large []revealLarge

	buf := make([]byte, 0, 1<<20)
	for _, root := range job.Roots {
		root = expandRevealRoot(root)
		if root == "" {
			continue
		}
		if _, err := os.Lstat(root); err != nil {
			continue
		}
		root = throughLink(root)
		stop := false
		_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if stop {
				return filepath.SkipAll
			}
			if ctx.Err() != nil || time.Now().After(deadline) || report.FilesSeen >= maxFiles || len(report.Matches) >= revealMaxMatches {
				report.Truncated = true
				stop = true
				return filepath.SkipAll
			}
			if err != nil {
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if path != root {
					if excludeNames[strings.ToLower(d.Name())] {
						return filepath.SkipDir
					}
					lp := strings.ToLower(path)
					for _, p := range excludePrefixes {
						// Whole folder names: /srv/data is not /srv/database.
						if lp == p || strings.HasPrefix(lp, strings.TrimSuffix(p, sep)+sep) {
							return filepath.SkipDir
						}
					}
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
				return nil
			}
			report.FilesSeen++
			if report.FilesSeen%200 == 0 {
				time.Sleep(3 * time.Millisecond) // be a neighbour, not a load
			}
			ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(d.Name()), "."))
			if !exts[ext] && len(exts) > 0 {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				report.Skipped++
				return nil
			}
			if info.Size() > maxSize || info.Size() == 0 {
				report.Skipped++
				return nil
			}
			if !since.IsZero() && info.ModTime().Before(since) {
				return nil
			}
			if len(hashes) > 0 {
				if info.Size() > revealReadCap {
					large = append(large, revealLarge{path, ext, info})
				} else {
					compare(path, ext, info)
				}
				return nil
			}
			known, have := index.lookup(path)
			var outcome revealOutcome // binary, or not to be read: not searched
			sum := known.sum
			switch {
			case have && known.outcome != nil:
				outcome = *known.outcome
				report.FromIndex++
			case have && known.binary:
				report.FromIndex++
			default:
				doc := revealRead(ctx, path, ext, maxSize, &buf)
				if doc.read {
					report.FilesRead++
					sum = hexSum(doc.sum)
				}
				outcome.ok, outcome.unreadable = doc.ok, doc.unreadable
				if doc.ok {
					outcome.found = searchReveal(doc.text, job, patterns)
				}
				if doc.final {
					index.store(path, revealKind(ext), doc, &outcome)
				} else {
					index.store(path, revealKind(ext), doc, nil)
				}
			}
			addRevealOutcome(report, patterns, path, info, sum, outcome)
			return nil
		})
		if stop {
			break
		}
	}
	slices.SortStableFunc(large, func(a, b revealLarge) int { return cmp.Compare(a.info.Size(), b.info.Size()) })
	for _, f := range large {
		if ctx.Err() != nil || time.Now().After(deadline) || len(report.Matches) >= revealMaxMatches {
			report.Truncated = true
			break
		}
		compare(f.path, f.ext, f.info)
	}
	// One that ran out of time in the middle, the last included.
	if len(large) > 0 && time.Now().After(deadline) {
		report.Truncated = true
	}
}

// addRevealOutcome puts what one file came to into the report, whether it was
// read just now or by an earlier scan.
func addRevealOutcome(report *proto.RevealReport, patterns []reveal.Compiled, path string, info fs.FileInfo, sum string, o revealOutcome) {
	if o.unreadable {
		report.Unreadable++
	}
	if !o.ok {
		report.Skipped++
		return
	}
	report.FilesScanned++
	for _, f := range o.found {
		if int(f.pattern) >= len(patterns) {
			continue
		}
		report.Matches = append(report.Matches, proto.RevealMatch{Path: path, Size: info.Size(), Modified: info.ModTime().UTC().Format(time.RFC3339),
			PatternID: patterns[f.pattern].ID, Count: int(f.count), Confirmed: int(f.confirmed), Snippet: f.snippet, SHA256: sum})
	}
	if len(o.found) > 0 {
		report.FilesMatched++
	}
}

// searchReveal is what a rule finds in one text. Nothing else than its
// arguments may decide it: the index keeps the result (revealPrint).
func searchReveal(text string, job proto.RevealJob, patterns []reveal.Compiled) []revealFound {
	minMatches := max(job.MinMatches, 1)
	// Where each pattern matched, for the proximity checks below. Pairs count
	// every match; groups only those that passed the pattern's validator.
	hits, confirmed := map[string][][]int{}, map[string][][]int{}
	var found []revealFound
	var shown, every [][]int // the match each finding shows; every match of any pattern
	for i, p := range patterns {
		locs := p.Re.FindAllStringIndex(text, -1)
		if len(job.RequirePairs) > 0 {
			hits[p.ID] = locs
		}
		if job.Snippets {
			every = append(every, locs...)
		}
		if len(locs) == 0 || len(locs) < minMatches && len(job.PatternGroups) == 0 {
			continue
		}
		valid := 0
		var show []int
		for _, loc := range locs {
			if p.Valid(text[loc[0]:loc[1]], revealContext(text, loc[0], loc[1])) {
				valid++
				if len(job.PatternGroups) > 0 {
					confirmed[p.ID] = append(confirmed[p.ID], loc)
				}
				if show == nil {
					show = loc
				}
			}
		}
		if len(locs) < minMatches || valid < minMatches && p.Validate != "" {
			continue // matched the shape, failed the check: not a finding
		}
		if show == nil {
			show = locs[0]
		}
		// Both counts are bounded by the size of a file, revealReadCap.
		found = append(found, revealFound{pattern: uint16(i), count: uint32(len(locs)), confirmed: uint32(valid)})
		shown = append(shown, show)
	}
	// A rule with groups or pairs reports nothing unless some of its patterns
	// turned up near each other: the shapes on their own were the false
	// positives it exists to suppress.
	if len(job.RequirePairs)+len(job.PatternGroups) > 0 &&
		!reveal.PairsHold(job.RequirePairs, hits) && !reveal.GroupsHold(job.PatternGroups, text, confirmed) {
		return nil
	}
	if job.Snippets {
		for i, at := range shown {
			found[i].snippet = reveal.Snippet(text, at[0], at[1], revealSnippetChars, every...)
		}
	}
	return found
}

// expandRevealRoot lets a rule say ~ for every home directory on Unix and
// %USERPROFILE%'s parent on Windows, which is where the data people care
// about actually lives.
func expandRevealRoot(root string) string {
	switch root {
	case "~", "$HOME", "%USERPROFILE%":
		if home := os.Getenv("HOME"); home != "" && home != "/" && home != "/root" {
			return home
		}
		if os.PathSeparator == '\\' {
			if d := os.Getenv("SystemDrive"); d != "" {
				return d + `\Users`
			}
			return `C:\Users`
		}
		if _, err := os.Stat("/Users"); err == nil {
			return "/Users"
		}
		return "/home"
	}
	return os.ExpandEnv(root)
}

var revealTagRe = regexp.MustCompile(`<[^>]+>`)

// revealDoc is what reading one file came to.
type revealDoc struct {
	text string
	read bool     // the content was read, whatever came of it
	sum  [32]byte // SHA-256 of the whole file, the bytes text came from
	ok   bool     // there is text to search
	// unreadable: a document whose text could not be read, or not all of it.
	unreadable bool
	binary     bool
	// final: the same content would come to the same text again. Not so for
	// a document that ran out of time.
	final bool
	// steady: the file stood still while it was read, and for long enough
	// before, that state stands for exactly this content.
	steady bool
	state  revealState
}

func hexSum(sum [32]byte) string { return hex.EncodeToString(sum[:]) }

// revealPDFTime bounds one PDF; the scan's own budget is only looked at
// between files.
const revealPDFTime = 5 * time.Second

// revealRead returns a file's searchable text. The file is read whole before
// it is searched, so no match is lost at the edge of a block. Plain files are
// taken as they are, refused if they look binary. Office documents are zip
// archives of XML; their text is the XML with the tags stripped, which is
// enough for a pattern that is looking for a number. PDFs have an extractor of
// their own (internal/pdftext).
//
// A change to the text it takes from a file needs a new version of the reader
// in reveal_index.go.
func revealRead(ctx context.Context, path, ext string, max int64, buf *[]byte) revealDoc {
	f, err := openRegular(path)
	if err != nil {
		return revealDoc{}
	}
	defer f.Close()
	before, changed, certain := revealOpenState(f)
	certain = certain && time.Since(changed) >= revealSettle
	*buf = (*buf)[:0]
	n, err := io.ReadFull(f, (*buf)[:cap(*buf)])
	if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
		return revealDoc{}
	}
	data := (*buf)[:n]
	if n == cap(*buf) {
		rest, err := io.ReadAll(io.LimitReader(f, max-int64(n)+1))
		if err != nil {
			return revealDoc{}
		}
		data = append(append([]byte{}, data...), rest...)
	}
	if int64(len(data)) > max {
		return revealDoc{} // grew past the limit since it was listed
	}
	doc := revealDoc{ok: true, read: true, final: true, sum: sha256.Sum256(data)}
	if certain {
		doc.state, _, certain = revealOpenState(f)
		doc.steady = certain && doc.state == before
	}
	switch ext {
	case "docx", "xlsx", "pptx", "odt", "ods":
		var whole bool
		doc.text, whole = revealOfficeText(data, max)
		doc.ok, doc.unreadable = doc.text != "", !whole
	case "pdf":
		var partial bool
		doc.text, partial, doc.final, err = revealPDFText(ctx, data, max)
		doc.ok, doc.unreadable = err == nil, err != nil || partial
	default:
		data = revealUTF8(data)
		if bytes.IndexByte(data[:min(len(data), 4096)], 0) >= 0 {
			doc.ok, doc.binary = false, true
			return doc
		}
		doc.text = string(data)
	}
	return doc
}

// revealUTF8 turns text that starts with the mark of UTF-16 into UTF-8. Windows
// writes it: PowerShell 5 for every > and Out-File, and Notepad as "Unicode".
// Every second byte of it is zero, so it would pass for a binary file.
func revealUTF8(data []byte) []byte {
	var order binary.ByteOrder
	switch {
	case bytes.HasPrefix(data, []byte{0xff, 0xfe}):
		order = binary.LittleEndian
	case bytes.HasPrefix(data, []byte{0xfe, 0xff}):
		order = binary.BigEndian
	default:
		return data
	}
	units := make([]uint16, len(data)/2-1)
	for i := range units {
		units[i] = order.Uint16(data[2*i+2:])
	}
	return []byte(string(utf16.Decode(units)))
}

// revealHash is revealRead for a search that only compares hashes: nothing but
// the sum is kept, so the size of the file does not matter to memory.
func revealHash(ctx context.Context, path string, max int64, deadline time.Time) revealDoc {
	f, err := openRegular(path)
	if err != nil {
		return revealDoc{}
	}
	defer f.Close()
	before, changed, certain := revealOpenState(f)
	certain = certain && time.Since(changed) >= revealSettle
	h := sha256.New()
	for n := int64(0); ; {
		got, err := io.CopyN(h, f, revealReadCap)
		if n += got; n > max {
			return revealDoc{} // grew past the limit since it was listed
		}
		if err == io.EOF {
			break
		}
		if err != nil || ctx.Err() != nil || time.Now().After(deadline) {
			return revealDoc{}
		}
		time.Sleep(3 * time.Millisecond) // a neighbour here too
	}
	doc := revealDoc{ok: true, read: true, final: true}
	h.Sum(doc.sum[:0])
	if certain {
		doc.state, _, certain = revealOpenState(f)
		doc.steady = certain && doc.state == before
	}
	return doc
}

// revealPDFText is pdftext.Extract with a last line of defence: the file is
// whatever a stranger mailed to somebody here, and the agent must outlive it.
// final is false when the time ran out, or the scan was cancelled.
func revealPDFText(ctx context.Context, data []byte, max int64) (text string, partial, final bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, revealPDFTime)
	defer cancel()
	defer func() {
		if p := recover(); p != nil {
			text, partial, err = "", false, fmt.Errorf("reading the PDF failed: %v", p)
		}
		final = ctx.Err() == nil
	}()
	text, partial, err = pdftext.Extract(ctx, data, int(min(max, revealReadCap)))
	return text, partial, false, err
}

// revealOfficeText reports whether it could read all of the document.
func revealOfficeText(data []byte, max int64) (string, bool) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", false // not a zip: damaged, or encrypted with a password
	}
	whole := true
	var sb strings.Builder
	for _, zf := range zr.File {
		name := strings.ToLower(zf.Name)
		if !strings.HasSuffix(name, ".xml") || strings.Contains(name, "rels") || strings.Contains(name, "theme") {
			continue
		}
		if int64(sb.Len()) > max {
			whole = false
			break
		}
		rc, err := zf.Open()
		if err != nil {
			whole = false
			continue
		}
		part, err := io.ReadAll(io.LimitReader(rc, max+1))
		rc.Close()
		if err != nil || int64(len(part)) > max {
			whole = false
		}
		sb.Write(revealTagRe.ReplaceAll(part, []byte(" ")))
	}
	return sb.String(), whole
}

// revealContext is the text a validator may look at around a match: the
// same window a snippet shows, unmasked, and never leaving the endpoint.
// It stops at the line: "card" on the line above says nothing about the
// number on this one.
func revealContext(text string, start, end int) string {
	from, to := start-48, end+48
	if from < 0 {
		from = 0
	}
	if to > len(text) {
		to = len(text)
	}
	if i := strings.LastIndexByte(text[from:start], '\n'); i >= 0 {
		from += i + 1
	}
	if i := strings.IndexByte(text[end:to], '\n'); i >= 0 {
		to = end + i
	}
	return text[from:to]
}
