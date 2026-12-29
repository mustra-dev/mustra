package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

const yaraTestEICAR = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

const yaraTestRule = `rule EICAR { strings: $s = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" condition: $s }`

func yaraTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{
		"clean.txt":         "nothing here",
		"sub/eicar.com":     yaraTestEICAR,
		"skipme/eicar2.com": yaraTestEICAR,
		"big/large.bin":     strings.Repeat("A", 2048) + yaraTestEICAR,
		"sub/deeper/x.txt":  "EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
		"sub/deeper/empty":  "",
		"glob/one.ps1":      yaraTestEICAR,
		"glob/two.txt":      yaraTestEICAR,
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestScanYaraFindsAndBounds(t *testing.T) {
	dir := yaraTree(t)
	job := proto.YaraScanJob{ScanID: "s1", Rules: []proto.YaraRuleSpec{{ID: "r1", Name: "EICAR", Source: yaraTestRule}},
		Paths:   []string{filepath.Join(dir, "sub"), filepath.Join(dir, "skipme"), filepath.Join(dir, "big"), filepath.Join(dir, "glob", "*.ps1")},
		Exclude: []string{"skipme"}, MaxFileBytes: 1024}
	rules, err := compileYaraJob(job)
	if err != nil {
		t.Fatal(err)
	}
	report := proto.YaraScanReport{}
	scanYara(context.Background(), job, rules, &report)
	got := map[string]proto.YaraFileMatch{}
	for _, m := range report.Matches {
		got[filepath.ToSlash(strings.TrimPrefix(m.Path, dir))] = m
	}
	for _, want := range []string{"/sub/eicar.com", "/sub/deeper/x.txt", "/glob/one.ps1"} {
		m, ok := got[want]
		if !ok {
			t.Errorf("no match for %s: %+v", want, report.Matches)
			continue
		}
		if m.RuleID != "r1" || len(m.SHA256) != 64 || len(m.Strings) != 1 || m.Strings[0].Data != "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" {
			t.Errorf("%s: %+v", want, m)
		}
	}
	// "skipme" is a root named directly, so the exclusion (which applies
	// to directories found while walking) does not stop it; the large
	// file is over the size cap; two.txt is outside the glob.
	if _, ok := got["/big/large.bin"]; ok {
		t.Error("a file over the size cap was scanned")
	}
	if _, ok := got["/glob/two.txt"]; ok {
		t.Error("the glob matched too much")
	}
	if report.FilesSkipped < 2 { // large.bin, empty
		t.Errorf("skipped %d", report.FilesSkipped)
	}
}

func TestScanYaraExcludesWhileWalking(t *testing.T) {
	dir := yaraTree(t)
	job := proto.YaraScanJob{ScanID: "s2", Rules: []proto.YaraRuleSpec{{ID: "r1", Name: "EICAR", Source: yaraTestRule}},
		Paths: []string{dir}, Exclude: []string{"skipme", filepath.Join(dir, "glob")}}
	rules, _ := compileYaraJob(job)
	report := proto.YaraScanReport{}
	scanYara(context.Background(), job, rules, &report)
	for _, m := range report.Matches {
		if strings.Contains(m.Path, "skipme") || strings.Contains(m.Path, "/glob/") {
			t.Errorf("excluded path scanned: %s", m.Path)
		}
	}
	if len(report.Matches) != 3 { // sub/eicar.com, sub/deeper/x.txt, big/large.bin
		t.Errorf("matches: %+v", report.Matches)
	}
}

func TestScanYaraCancelAndLimits(t *testing.T) {
	dir := yaraTree(t)
	job := proto.YaraScanJob{Rules: []proto.YaraRuleSpec{{ID: "r1", Name: "EICAR", Source: yaraTestRule}}, Paths: []string{dir}}
	rules, _ := compileYaraJob(job)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	report := proto.YaraScanReport{}
	scanYara(ctx, job, rules, &report)
	if !report.Cancelled || report.FilesScanned != 0 {
		t.Errorf("cancelled scan: %+v", report)
	}
	job.MaxFiles = 2
	report = proto.YaraScanReport{}
	scanYara(context.Background(), job, rules, &report)
	if !report.Truncated || report.FilesScanned+report.FilesSkipped > 2 {
		t.Errorf("file cap: %+v", report)
	}
	l := yaraLimitsFor(proto.YaraScanJob{MaxFileBytes: 1 << 40, MaxFiles: 1 << 30, TimeBudgetSeconds: 1 << 20})
	if l.maxBytes != yaraMaxFileBytesCap || l.maxFiles != yaraMaxFilesCap || time.Until(l.deadline) > yaraBudgetCap {
		t.Errorf("caps not applied: %+v", l)
	}
}

func TestStartYaraScanRefusesBadRules(t *testing.T) {
	a := &Agent{}
	res := a.startYaraScan(context.Background(), &proto.YaraScanJob{ScanID: "x", Paths: []string{"/tmp"},
		Rules: []proto.YaraRuleSpec{{ID: "r", Name: "bad", Source: `import "cuckoo" rule a { condition: true }`}}})
	if res.OK || !strings.Contains(res.Error, "rule bad") || !strings.Contains(res.Error, "this module is not supported") {
		t.Errorf("%+v", res)
	}
	if res := a.startYaraScan(context.Background(), nil); res.OK {
		t.Error("nil job accepted")
	}
}

func TestScanYaraRecursivePaths(t *testing.T) {
	dir, err := filepath.EvalSymlinks(yaraTree(t))
	if err != nil {
		t.Fatal(err)
	}
	outside := yaraTree(t)
	if err := os.Symlink(outside, filepath.Join(dir, "sub", "link")); err != nil {
		t.Skip(err)
	}
	scan := func(job proto.YaraScanJob) (map[string]bool, proto.YaraScanReport) {
		t.Helper()
		job.Rules = []proto.YaraRuleSpec{{ID: "r1", Name: "EICAR", Source: yaraTestRule}}
		rules, err := compileYaraJob(job)
		if err != nil {
			t.Fatal(err)
		}
		var report proto.YaraScanReport
		scanYara(context.Background(), job, rules, &report)
		got := map[string]bool{}
		for _, m := range report.Matches {
			got[filepath.ToSlash(strings.TrimPrefix(m.Path, dir))] = true
		}
		return got, report
	}
	want := func(name string, got map[string]bool, paths ...string) {
		t.Helper()
		if len(got) != len(paths) {
			t.Errorf("%s: got %v, want %v", name, got, paths)
		}
		for _, p := range paths {
			if !got[p] {
				t.Errorf("%s: %s missing from %v", name, p, got)
			}
		}
	}
	got, _ := scan(proto.YaraScanJob{Paths: []string{filepath.Join(dir, "**", "*.com")}, Exclude: []string{"skipme"}})
	want("a name at any depth, not through the link", got, "/sub/eicar.com")
	got, _ = scan(proto.YaraScanJob{Paths: []string{filepath.Join(dir, "sub", "**")}})
	want("everything below", got, "/sub/eicar.com", "/sub/deeper/x.txt")
	got, _ = scan(proto.YaraScanJob{Paths: []string{filepath.Join(dir, "**", "*.com")}, Exclude: []string{filepath.Join(dir, "sub")}})
	want("excluded by path", got, "/skipme/eicar2.com")
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Skip(err)
	}
	got, _ = scan(proto.YaraScanJob{Paths: []string{filepath.Join(alias, "**", "*.com")}, Exclude: []string{filepath.Join(alias, "sub")}})
	want("excluded by a path that goes through a link", got, "/skipme/eicar2.com")
	got, report := scan(proto.YaraScanJob{Paths: []string{filepath.Join(dir, "**")}, MaxFiles: 2})
	if !report.Truncated || report.FilesScanned+report.FilesSkipped > 2 {
		t.Errorf("file limit: %v %+v", got, report)
	}
	got, report = scan(proto.YaraScanJob{Paths: []string{`C:\Users\**\*.exe`, filepath.Join(dir, "nowhere", "**")}})
	if len(got) != 0 || report.Error != "" || report.Truncated {
		t.Errorf("another platform's pattern and a missing folder: %v %+v", got, report)
	}
	a := &Agent{}
	res := a.startYaraScan(context.Background(), &proto.YaraScanJob{ScanID: "x", Paths: []string{"/tmp/a**"},
		Rules: []proto.YaraRuleSpec{{ID: "r", Name: "ok", Source: yaraTestRule}}})
	if res.OK || !strings.Contains(res.Error, "whole folders") {
		t.Errorf("a ** within a name: %+v", res)
	}
}

// A rule comes with the ones it depends on; only it is reported, and what
// it could not decide is said.
func TestScanYaraDependenciesAndNotEvaluated(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte(yaraTestEICAR+strings.Repeat("a", 4000)), 0o600); err != nil {
		t.Fatal(err)
	}
	job := proto.YaraScanJob{ScanID: "s", Paths: []string{dir}, Rules: []proto.YaraRuleSpec{
		{ID: "r1", Name: "main", Source: `rule helper { strings: $s = "EICAR" condition: $s } rule main { condition: helper }`},
		{ID: "r2", Name: "endless", Source: `rule endless { condition: for all i in (1..1000000000) : ( i > 0 ) }`}}}
	rules, err := compileYaraJob(job)
	if err != nil {
		t.Fatal(err)
	}
	var rep proto.YaraScanReport
	scanYara(context.Background(), job, rules, &rep)
	if len(rep.Matches) != 1 || rep.Matches[0].Rule != "main" || rep.Matches[0].RuleID != "r1" {
		t.Errorf("matches: %+v", rep.Matches)
	}
	if len(rep.NotEvaluated) != 1 || rep.NotEvaluated[0].Rule != "endless" || rep.NotEvaluated[0].Count != 1 ||
		rep.NotEvaluated[0].Example != filepath.Join(dir, "a") {
		t.Errorf("not evaluated: %+v", rep.NotEvaluated)
	}
	job.Rules[0].Name = "other"
	if _, err := compileYaraJob(job); err == nil {
		t.Error("a source without the rule it is for was accepted")
	}
}

func TestStartYaraMemoryRefusals(t *testing.T) {
	src := `import "pe" rule a { condition: pe.is_pe }`
	job := &proto.YaraScanJob{ScanID: "m", Memory: &proto.YaraMemoryTarget{}, Rules: []proto.YaraRuleSpec{{ID: "1", Name: "a", Source: src}}}
	rules, err := compileYaraJob(*job)
	if err != nil {
		t.Fatal(err)
	}
	err = checkYaraMemoryJob(job, rules)
	want := "pe or elf module"
	if memoryScanSupported() != nil {
		want = "not supported on"
	}
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("got %v, want %q", err, want)
	}
}
