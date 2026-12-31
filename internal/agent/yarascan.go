package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/yara"
)

// YARA scans on this endpoint.
//
// The rules arrive with the command and are compiled here by the same
// package the server validated them with, so a rule the server accepted
// cannot mean something different on the endpoint. One scan runs at a
// time, on a thread at the lowest scheduling priority the platform offers,
// and it sleeps between files for as long as the last file took: a scan
// must never be the reason somebody's machine is slow. Every scan is
// bounded by files, bytes per file, total time and matches, and can be
// cancelled.

const (
	yaraDefaultMaxFileBytes = 16 << 20
	yaraMaxFileBytesCap     = 64 << 20
	yaraDefaultMaxFiles     = 20000
	yaraMaxFilesCap         = 200000
	yaraDefaultBudget       = 5 * time.Minute
	yaraBudgetCap           = 30 * time.Minute
	yaraMaxFileMatches      = 500
	yaraQueueCap            = 8
	yaraMaxPause            = 50 * time.Millisecond
)

// Not entered by a scan of what is above them: pseudo-filesystems whose
// "files" are kernel state, devices or endless streams.
var yaraSkipPrefixes = []string{"/proc", "/sys", "/dev", "/run"}

// yaraSkipsFor is yaraSkipPrefixes without the one a requested path is in:
// /dev/shm and /run hold ordinary files too. /proc and /sys never do.
func yaraSkipsFor(requested string) []string {
	return slices.DeleteFunc(slices.Clone(yaraSkipPrefixes), func(p string) bool {
		return (p == "/dev" || p == "/run") && (requested == p || strings.HasPrefix(requested, p+"/"))
	})
}

type yaraState struct {
	mu      sync.Mutex
	running string
	cancel  context.CancelFunc
	queue   []proto.YaraScanJob
}

func (a *Agent) startYaraScan(ctx context.Context, job *proto.YaraScanJob) proto.AgentCommandResult {
	if job == nil || job.ScanID == "" || len(job.Rules) == 0 || (len(job.Paths) == 0 && job.Memory == nil) {
		return proto.AgentCommandResult{Error: "yara_scan needs a scan id, rules and paths"}
	}
	// Refuse here rather than after the queue: a rule this agent cannot
	// compile is an answer the operator should get now.
	rules, err := compileYaraJob(*job)
	if err != nil {
		return proto.AgentCommandResult{Error: err.Error()}
	}
	if job.Memory != nil {
		if err := checkYaraMemoryJob(job, rules); err != nil {
			return proto.AgentCommandResult{Error: err.Error()}
		}
	}
	for _, p := range job.Paths {
		if job.Origin == proto.YaraOriginFileChange {
			break // names, which can look like anything
		}
		if err := proto.CheckEvidencePattern(p, runtime.GOOS == "windows"); err != nil && yaraPathIsOurs(p) {
			return proto.AgentCommandResult{Error: err.Error()}
		}
	}
	a.yara.mu.Lock()
	defer a.yara.mu.Unlock()
	if a.yara.running != "" {
		if len(a.yara.queue) >= yaraQueueCap {
			return proto.AgentCommandResult{Error: "YARA scan queue is full on this endpoint; " + a.yara.running + " is running"}
		}
		a.yara.queue = append(a.yara.queue, *job)
		return proto.AgentCommandResult{OK: true, Output: "scan queued behind " + a.yara.running}
	}
	a.launchYaraLocked(ctx, *job)
	return proto.AgentCommandResult{OK: true, Output: "scan started"}
}

// launchYaraLocked starts the job; the caller holds a.yara.mu. When it
// finishes, the next queued job starts.
func (a *Agent) launchYaraLocked(ctx context.Context, job proto.YaraScanJob) {
	rctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	a.yara.running, a.yara.cancel = job.ScanID, cancel
	go func() {
		stop := context.AfterFunc(ctx, cancel)
		report := a.runYaraScan(rctx, job)
		stop()
		cancel()
		a.publishYaraReport(ctx, report)
		a.yara.mu.Lock()
		defer a.yara.mu.Unlock()
		a.yara.running, a.yara.cancel = "", nil
		if len(a.yara.queue) > 0 && ctx.Err() == nil {
			next := a.yara.queue[0]
			a.yara.queue = a.yara.queue[1:]
			a.launchYaraLocked(ctx, next)
		}
	}()
}

func (a *Agent) cancelYaraScan(ctx context.Context, scanID string) proto.AgentCommandResult {
	a.yara.mu.Lock()
	if scanID != "" && a.yara.running == scanID {
		a.yara.cancel()
		a.yara.mu.Unlock()
		return proto.AgentCommandResult{OK: true, Output: "scan cancelled"}
	}
	for i, j := range a.yara.queue {
		if j.ScanID == scanID {
			a.yara.queue = append(a.yara.queue[:i], a.yara.queue[i+1:]...)
			a.yara.mu.Unlock()
			now := time.Now().UTC().Format(time.RFC3339)
			a.publishYaraReport(ctx, proto.YaraScanReport{ScanID: j.ScanID, AgentID: a.agentID, Origin: j.Origin,
				Started: now, Finished: now, Cancelled: true, Matches: []proto.YaraFileMatch{}})
			return proto.AgentCommandResult{OK: true, Output: "queued scan removed"}
		}
	}
	a.yara.mu.Unlock()
	return proto.AgentCommandResult{OK: true, Output: proto.YaraNoSuchScan}
}

type compiledYaraRule struct {
	id, name string
	rs       *yara.Ruleset
}

func compileYaraJob(job proto.YaraScanJob) ([]compiledYaraRule, error) {
	out := make([]compiledYaraRule, 0, len(job.Rules))
	for _, r := range job.Rules {
		rs, err := yara.Compile(r.Source)
		if err != nil {
			return nil, &yaraRuleError{name: r.Name, err: err}
		}
		// The source may bring other rules along that this one depends on.
		if len(rs.Rules) > 1 {
			if rs = rs.Only(r.Name); rs == nil {
				return nil, &yaraRuleError{name: r.Name, err: errors.New("the rule is not in the source that came with it")}
			}
		}
		out = append(out, compiledYaraRule{id: r.ID, name: rs.Rules[0].Name, rs: rs})
	}
	return out, nil
}

type yaraRuleError struct {
	name string
	err  error
}

func (e *yaraRuleError) Error() string { return "rule " + e.name + ": " + e.err.Error() }

func (a *Agent) publishYaraReport(ctx context.Context, report proto.YaraScanReport) {
	raw, err := json.Marshal(report)
	if err != nil {
		a.logger.Error("marshal yara report failed", "error", err)
		return
	}
	snap := proto.SensorSnapshot{AgentID: a.agentID, Sensor: proto.SensorYara, Timestamp: time.Now().UTC(), Data: raw}
	payload, _ := json.Marshal(snap)
	if err := a.pub.Publish(context.WithoutCancel(ctx), bnats.AgentSensor(a.agentID, string(proto.SensorYara)), payload); err != nil {
		a.logger.Error("publish yara report failed", "error", err)
	}
	a.logger.Info("yara scan finished", "scan", report.ScanID, "origin", report.Origin, "files_scanned", report.FilesScanned,
		"processes_scanned", report.ProcessesScanned,
		"matches", len(report.Matches)+len(report.ProcessMatches), "not_evaluated", len(report.NotEvaluated), "truncated", report.Truncated, "cancelled", report.Cancelled, "error", report.Error)
}

func (a *Agent) runYaraScan(ctx context.Context, job proto.YaraScanJob) proto.YaraScanReport {
	report := proto.YaraScanReport{ScanID: job.ScanID, AgentID: a.agentID, Origin: job.Origin,
		Started: time.Now().UTC().Format(time.RFC3339), Matches: []proto.YaraFileMatch{}}
	rules, err := compileYaraJob(job)
	if err != nil {
		report.Error = err.Error()
	} else {
		// The walk runs on its own OS thread at background priority; the
		// thread is discarded when the goroutine ends, so the priority
		// never leaks onto other agent work.
		done := make(chan struct{})
		go func() {
			defer close(done)
			runtime.LockOSThread()
			lowerThreadPriority()
			if job.Memory != nil {
				scanYaraMemory(ctx, job, rules, &report)
			} else {
				scanYara(ctx, job, rules, &report)
			}
		}()
		<-done
	}
	report.Cancelled = report.Cancelled || ctx.Err() != nil
	report.Finished = time.Now().UTC().Format(time.RFC3339)
	return report
}

type yaraLimits struct {
	maxBytes int64
	maxFiles int
	deadline time.Time
	// interrupted ends the rules' work on one file or process.
	interrupted func() bool
}

func yaraLimitsFor(job proto.YaraScanJob) yaraLimits {
	l := yaraLimits{maxBytes: job.MaxFileBytes, maxFiles: job.MaxFiles}
	if l.maxBytes <= 0 {
		l.maxBytes = yaraDefaultMaxFileBytes
	}
	l.maxBytes = min(l.maxBytes, yaraMaxFileBytesCap)
	if l.maxFiles <= 0 {
		l.maxFiles = yaraDefaultMaxFiles
	}
	l.maxFiles = min(l.maxFiles, yaraMaxFilesCap)
	budget := time.Duration(job.TimeBudgetSeconds) * time.Second
	if budget <= 0 {
		budget = yaraDefaultBudget
	}
	l.deadline = time.Now().Add(min(budget, yaraBudgetCap))
	return l
}

// yaraPathIsOurs is false for a path written for the other kind of system: a
// scan of a mixed group carries both, and the ones that are not this
// endpoint's match nothing here.
func yaraPathIsOurs(p string) bool {
	return proto.IsWindowsPath(p) == (runtime.GOOS == "windows")
}

// expandYaraPath turns one requested path into the roots to visit: a
// glob's matches, or the path itself. A pattern with ** is searched by walk
// and means what it does in evidence paths; its matches are files.
func expandYaraPath(p string, walk *evidenceWalk) []string {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil
	}
	if proto.RecursiveEvidencePattern(p, runtime.GOOS == "windows") {
		if !yaraPathIsOurs(p) {
			return nil
		}
		// An error is a start folder that is not there, or a cancelled scan.
		files, _ := walk.find(p)
		return files
	}
	if strings.ContainsAny(p, "*?[") {
		m, err := filepath.Glob(p)
		if err != nil {
			return nil
		}
		return m
	}
	return []string{p}
}

func scanYara(ctx context.Context, job proto.YaraScanJob, rules []compiledYaraRule, report *proto.YaraScanReport) {
	lim := yaraLimitsFor(job)
	excludeNames := map[string]bool{}
	var excludePrefixes []string
	for _, x := range job.Exclude {
		if strings.ContainsAny(x, `/\`) {
			x = filepath.Clean(x)
			excludePrefixes = append(excludePrefixes, x)
			// A search for ** reports paths with links resolved, like
			// /private/var for /var on a Mac.
			if real, err := filepath.EvalSymlinks(x); err == nil && real != x {
				excludePrefixes = append(excludePrefixes, real)
			}
		} else if x != "" {
			excludeNames[x] = true
		}
	}
	skips := yaraSkipPrefixes
	excluded := func(path, name string) bool {
		if excludeNames[name] {
			return true
		}
		for _, list := range [][]string{excludePrefixes, skips} {
			for _, p := range list {
				if path == p || strings.HasPrefix(path, p+string(filepath.Separator)) {
					return true
				}
			}
		}
		return false
	}
	seen := map[string]bool{}
	walk := newEvidenceWalk(ctx, lim.maxFiles, "")
	// Nothing is written while scanning, so there is no folder to avoid.
	walk.staging, walk.deadline = "", lim.deadline
	otherMount := walk.skipMount
	walk.skipMount = func(path string) bool { return excluded(path, filepath.Base(path)) || otherMount(path) }
	defer func() { report.Truncated = report.Truncated || walk.truncated }()
	stop := func() bool {
		if ctx.Err() != nil {
			report.Cancelled = true
			return true
		}
		if time.Now().After(lim.deadline) || report.FilesScanned+report.FilesSkipped >= lim.maxFiles || len(report.Matches) >= yaraMaxFileMatches {
			report.Truncated = true
			return true
		}
		return false
	}
	// Within a file, only time and a cancellation end the work.
	lim.interrupted = func() bool { return ctx.Err() != nil || time.Now().After(lim.deadline) }
	for _, requested := range job.Paths {
		pattern := job.Origin != proto.YaraOriginFileChange
		if pattern {
			requested = strings.TrimSpace(requested)
		}
		skips = yaraSkipsFor(filepath.Clean(requested)) // the search below goes by it
		roots, named := []string{requested}, false
		if pattern {
			roots = expandYaraPath(requested, walk)
			// A folder named itself is meant even when it is a link. What a
			// wildcard matches or a user changed could lead anywhere.
			named = len(roots) == 1 && roots[0] == requested
		}
		for _, root := range roots {
			if stop() {
				return
			}
			root = filepath.Clean(root)
			if named {
				root = throughLink(root)
			}
			info, err := os.Lstat(root)
			if err != nil {
				report.FilesSkipped++
				continue
			}
			if !info.IsDir() {
				if info.Mode().IsRegular() && !seen[root] {
					seen[root] = true
					scanYaraFile(root, info.Size(), lim, rules, report)
				}
				continue
			}
			_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
				if stop() {
					return filepath.SkipAll
				}
				if err != nil {
					if d != nil && d.IsDir() {
						return filepath.SkipDir
					}
					return nil
				}
				if d.IsDir() {
					if path == root {
						return nil
					}
					if excluded(path, d.Name()) {
						return filepath.SkipDir
					}
					return nil
				}
				if !d.Type().IsRegular() || seen[path] {
					return nil
				}
				seen[path] = true
				fi, err := d.Info()
				if err != nil {
					report.FilesSkipped++
					return nil
				}
				scanYaraFile(path, fi.Size(), lim, rules, report)
				return nil
			})
		}
	}
}

func scanYaraFile(path string, size int64, lim yaraLimits, rules []compiledYaraRule, report *proto.YaraScanReport) {
	if size > lim.maxBytes || size == 0 {
		report.FilesSkipped++
		return
	}
	start := time.Now()
	f, err := os.Open(path)
	if err != nil {
		report.FilesSkipped++
		return
	}
	data, err := io.ReadAll(io.LimitReader(f, lim.maxBytes+1))
	f.Close()
	if err != nil || int64(len(data)) > lim.maxBytes {
		report.FilesSkipped++
		return
	}
	report.FilesScanned++
	report.BytesScanned += int64(len(data))
	var sum string
	buf := yara.NewBuffer(data)
	for _, r := range rules {
		res := r.rs.ScanBuffer(buf, yara.ScanOptions{MaxStrings: 10, MaxData: 64, Stop: lim.interrupted})
		noteNotEvaluated(report, r, res, path)
		for _, m := range res.Matches {
			if sum == "" {
				h := sha256.Sum256(data)
				sum = hex.EncodeToString(h[:])
			}
			fm := proto.YaraFileMatch{RuleID: r.id, Rule: m.Rule, Path: path, SHA256: sum, Size: int64(len(data))}
			for _, s := range m.Strings {
				fm.Strings = append(fm.Strings, proto.YaraStringHit{ID: s.ID, Offset: s.Offset, Length: s.Length, Data: yara.Printable(s.Data)})
			}
			if len(report.Matches) < yaraMaxFileMatches {
				report.Matches = append(report.Matches, fm)
			}
		}
	}
	// Give back as much time as the file took, so a scan uses at most
	// about half of one core however large the tree.
	time.Sleep(min(time.Since(start), yaraMaxPause))
}

// noteNotEvaluated adds what a rule could not decide to the report, one
// entry per rule.
func noteNotEvaluated(report *proto.YaraScanReport, r compiledYaraRule, res yara.Result, where string) {
	for _, n := range res.NotEvaluated {
		if n.Reason == yara.ReasonStopped {
			// The end of the scan, not something about the rule; the report
			// says cancelled as well when that is why.
			report.Truncated = true
			continue
		}
		addNotEvaluated(report, proto.YaraNotEvaluated{RuleID: r.id, Rule: r.name, Reason: n.Reason, Count: 1, Example: where})
	}
}

func addNotEvaluated(report *proto.YaraScanReport, n proto.YaraNotEvaluated) {
	for i := range report.NotEvaluated {
		if report.NotEvaluated[i].RuleID == n.RuleID {
			report.NotEvaluated[i].Count += n.Count
			return
		}
	}
	report.NotEvaluated = append(report.NotEvaluated, n)
}
