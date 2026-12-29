package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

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

func (a *Agent) runRevealScan(ctx context.Context, job proto.RevealJob) {
	report := proto.RevealReport{ScanID: job.ScanID, RuleID: job.RuleID, AgentID: a.agentID,
		Started: time.Now().UTC().Format(time.RFC3339), Matches: []proto.RevealMatch{}}
	patterns, err := reveal.Compile(job.Patterns)
	if err != nil {
		report.Error = err.Error()
	} else {
		scanReveal(ctx, job, patterns, &report)
	}
	report.Finished = time.Now().UTC().Format(time.RFC3339)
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
		"files_matched", report.FilesMatched, "matches", len(report.Matches), "truncated", report.Truncated, "error", report.Error)
}

const (
	revealMaxMatches   = 5000
	revealReadCap      = 8 << 20 // never read more than this of one file, whatever the rule says
	revealSnippetChars = 24
)

func scanReveal(ctx context.Context, job proto.RevealJob, patterns []reveal.Compiled, report *proto.RevealReport) {
	maxSize := job.MaxSizeBytes
	if maxSize <= 0 || maxSize > revealReadCap {
		maxSize = revealReadCap
	}
	maxFiles := job.MaxFiles
	if maxFiles <= 0 {
		maxFiles = 100000
	}
	budget := time.Duration(job.TimeBudgetSeconds) * time.Second
	if budget <= 0 {
		budget = 10 * time.Minute
	}
	deadline := time.Now().Add(budget)
	minMatches := job.MinMatches
	if minMatches <= 0 {
		minMatches = 1
	}
	exts := map[string]bool{}
	for _, e := range job.Extensions {
		exts[strings.ToLower(strings.TrimPrefix(e, "."))] = true
	}
	if len(exts) == 0 {
		for _, e := range revealDefaultExtensions {
			exts[e] = true
		}
	}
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

	buf := make([]byte, 0, 1<<20)
	for _, root := range job.Roots {
		root = expandRevealRoot(root)
		if root == "" {
			continue
		}
		if _, err := os.Lstat(root); err != nil {
			continue
		}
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
						if strings.HasPrefix(lp, p) {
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
			if !exts[ext] {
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
			doc := revealRead(ctx, path, ext, maxSize, &buf)
			if doc.unreadable {
				report.Unreadable++
			}
			if !doc.ok {
				report.Skipped++
				return nil
			}
			text := doc.text
			report.FilesScanned++
			matched := false
			// Where each pattern matched, for the proximity checks below.
			// Pairs count every match; groups only those that passed the
			// pattern's validator.
			hits, confirmed := map[string][][]int{}, map[string][][]int{}
			var found []proto.RevealMatch
			var shown, every [][]int // the match each finding shows; every match of any pattern
			for _, p := range patterns {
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
				m := proto.RevealMatch{Path: path, Size: info.Size(), Modified: info.ModTime().UTC().Format(time.RFC3339), PatternID: p.ID, Count: len(locs), SHA256: doc.sum}
				var show []int
				for _, loc := range locs {
					if p.Valid(text[loc[0]:loc[1]], revealContext(text, loc[0], loc[1])) {
						m.Confirmed++
						if len(job.PatternGroups) > 0 {
							confirmed[p.ID] = append(confirmed[p.ID], loc)
						}
						if show == nil {
							show = loc
						}
					}
				}
				if len(locs) < minMatches || m.Confirmed < minMatches && p.Validate != "" {
					continue // matched the shape, failed the check: not a finding
				}
				if show == nil {
					show = locs[0]
				}
				found, shown = append(found, m), append(shown, show)
				matched = true
			}
			// A rule with groups or pairs reports nothing unless some of its
			// patterns turned up near each other: the shapes on their own
			// were the false positives it exists to suppress.
			if len(job.RequirePairs)+len(job.PatternGroups) > 0 &&
				!reveal.PairsHold(job.RequirePairs, hits) && !reveal.GroupsHold(job.PatternGroups, text, confirmed) {
				return nil
			}
			if matched {
				if job.Snippets {
					for i, at := range shown {
						found[i].Snippet = reveal.Snippet(text, at[0], at[1], revealSnippetChars, every...)
					}
				}
				report.Matches = append(report.Matches, found...)
				report.FilesMatched++
			}
			return nil
		})
		if stop {
			break
		}
	}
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
	sum  string // SHA-256 of the whole file, the bytes text came from
	ok   bool
	// unreadable: a document whose text could not be read, or not all of it.
	unreadable bool
}

// revealPDFTime bounds one PDF; the scan's own budget is only looked at
// between files.
const revealPDFTime = 5 * time.Second

// revealRead returns a file's searchable text. The file is read whole before
// it is searched, so no match is lost at the edge of a block. Plain files are
// taken as they are, refused if they look binary. Office documents are zip
// archives of XML; their text is the XML with the tags stripped, which is
// enough for a pattern that is looking for a number. PDFs have an extractor of
// their own (internal/pdftext).
func revealRead(ctx context.Context, path, ext string, max int64, buf *[]byte) revealDoc {
	f, err := openRegular(path)
	if err != nil {
		return revealDoc{}
	}
	defer f.Close()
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
	doc := revealDoc{ok: true}
	switch ext {
	case "docx", "xlsx", "pptx", "odt", "ods":
		var whole bool
		doc.text, whole = revealOfficeText(data, max)
		doc.ok, doc.unreadable = doc.text != "", !whole
	case "pdf":
		var partial bool
		doc.text, partial, err = revealPDFText(ctx, data, max)
		doc.ok, doc.unreadable = err == nil, err != nil || partial
	default:
		if bytes.IndexByte(data[:min(len(data), 4096)], 0) >= 0 {
			return revealDoc{} // binary
		}
		doc.text = string(data)
	}
	if doc.ok {
		doc.sum = revealSum(data)
	}
	return doc
}

// revealPDFText is pdftext.Extract with a last line of defence: the file is
// whatever a stranger mailed to somebody here, and the agent must outlive it.
func revealPDFText(ctx context.Context, data []byte, max int64) (text string, partial bool, err error) {
	defer func() {
		if p := recover(); p != nil {
			text, partial, err = "", false, fmt.Errorf("reading the PDF failed: %v", p)
		}
	}()
	ctx, cancel := context.WithTimeout(ctx, revealPDFTime)
	defer cancel()
	return pdftext.Extract(ctx, data, int(min(max, revealReadCap)))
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
