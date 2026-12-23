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
		Rules: []proto.YaraRuleSpec{{ID: "r", Name: "bad", Source: `import "pe" rule a { condition: true }`}}})
	if res.OK || !strings.Contains(res.Error, "rule bad") || !strings.Contains(res.Error, "modules are not supported") {
		t.Errorf("%+v", res)
	}
	if res := a.startYaraScan(context.Background(), nil); res.OK {
		t.Error("nil job accepted")
	}
}
