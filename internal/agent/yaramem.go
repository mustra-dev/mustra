package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/yara"
)

// YARA scans of process memory.
//
// A scan reads and never writes, and does not stop or trace the processes,
// so what it sees is not one instant. It keeps to itself how much it reads:
// per process, in total, and in time, with a pause after each piece like the
// scan of files has. What it reports is where a rule matched, never what is
// there: memory holds passwords and keys, and collecting it is what evidence
// collection is for, with its own approval.

const (
	yaraMemPerProcess = 256 << 20
	yaraMemTotal      = 2 << 30
	yaraMemProcesses  = 4096
	// yaraMemWindow is searched at a time. A match that starts in it may
	// run yaraMemOverlap further.
	yaraMemWindow  = 8 << 20
	yaraMemOverlap = 64 << 10
	yaraMemLead    = 2 // bytes a "fullword" string looks back
)

// The reasons processes are left out, as the report counts them.
const (
	skipSelf      = "the agent itself"
	skipProtected = "protected by the operating system"
	skipGone      = "ended or replaced while it was read"
	skipKernel    = "without memory of its own"
	skipLSASS     = "lsass.exe, which security software guards"
)

// memRegion is a stretch of a process's memory worth searching.
type memRegion struct {
	start, end  uint64
	perms, path string
}

// procMemory is one opened process.
type procMemory interface {
	// regions lists what to search, in ascending order. partial says that
	// the list leaves out something it should have.
	regions(stop func() bool) (list []memRegion, partial bool, err error)
	// read fills b from addr, all of it or nothing.
	read(addr uint64, b []byte) bool
	Close() error
}

const yaraMemFileRule = "it uses the pe or elf module, which reads files; process memory has no such headers"

// checkYaraMemoryJob refuses what could never give a result.
func checkYaraMemoryJob(job *proto.YaraScanJob, rules []compiledYaraRule) error {
	if err := memoryScanSupported(); err != nil {
		return err
	}
	for _, p := range job.Memory.Processes {
		if _, err := path.Match(p, ""); err != nil {
			return fmt.Errorf("process name %q: %w", p, err)
		}
	}
	for _, r := range rules {
		if !r.rs.ReadsFile() {
			return nil
		}
	}
	return errors.New("every rule uses the pe or elf module, which reads files; process memory has no such headers")
}

func processWanted(patterns []string, name string) bool {
	for _, p := range patterns {
		if ok, _ := path.Match(strings.ToLower(p), strings.ToLower(name)); ok {
			return true
		}
	}
	return len(patterns) == 0
}

func scanYaraMemory(ctx context.Context, job proto.YaraScanJob, all []compiledYaraRule, report *proto.YaraScanReport) {
	lim := yaraLimitsFor(job)
	lim.interrupted = func() bool { return ctx.Err() != nil || time.Now().After(lim.deadline) }
	report.Memory = true
	report.ProcessesSkipped = map[string]int{}
	if err := memoryScanSupported(); err != nil {
		report.Error = err.Error()
		return
	}
	var rules []compiledYaraRule
	for _, r := range all {
		if !r.rs.ReadsFile() {
			rules = append(rules, r)
		}
	}
	defer func() {
		for _, r := range all {
			if r.rs.ReadsFile() {
				addNotEvaluated(report, proto.YaraNotEvaluated{RuleID: r.id, Rule: r.name, Reason: yaraMemFileRule, Count: report.ProcessesScanned})
			}
		}
	}()
	pids, err := process.PidsWithContext(ctx)
	if err != nil {
		report.Error = "listing processes: " + err.Error()
		return
	}
	sort.Slice(pids, func(i, j int) bool { return pids[i] < pids[j] })
	buf := make([]byte, yaraMemLead+yaraMemWindow+yaraMemOverlap)
	for _, pid := range pids {
		if ctx.Err() != nil {
			report.Cancelled = true
			return
		}
		if time.Now().After(lim.deadline) || report.BytesScanned >= yaraMemTotal || report.ProcessesScanned >= yaraMemProcesses ||
			len(report.ProcessMatches) >= yaraMaxFileMatches {
			report.Truncated = true
			return
		}
		if why := scanYaraProcess(pid, job.Memory.Processes, lim, rules, buf, report); why != "" {
			report.ProcessesSkipped[why]++
		}
	}
	report.Cancelled = ctx.Err() != nil
}

// scanYaraProcess matches the rules against one process. It returns why the
// process was left out, or nothing; one that is not asked for is neither
// scanned nor left out.
func scanYaraProcess(pid int32, wanted []string, lim yaraLimits, rules []compiledYaraRule, buf []byte, report *proto.YaraScanReport) (skipped string) {
	p, err := process.NewProcess(pid)
	if err != nil {
		return "" // gone since the list was made
	}
	name, err := p.Name()
	if err != nil || !processWanted(wanted, name) {
		return ""
	}
	if int(pid) == os.Getpid() {
		return skipSelf // it holds the rules, so it would match them
	}
	if why := neverRead(name); why != "" {
		return why
	}
	created, err := p.CreateTime()
	if err != nil {
		return skipGone
	}
	mem, err := openProcMemory(pid)
	if err != nil {
		return openFailure(err)
	}
	defer mem.Close()
	regions, partial, err := mem.regions(lim.interrupted)
	if err != nil {
		return openFailure(err)
	}
	if len(regions) == 0 {
		return skipKernel
	}
	regionAt := func(addr uint64) (memRegion, bool) {
		i := sort.Search(len(regions), func(i int) bool { return regions[i].end > addr })
		if i == len(regions) || regions[i].start > addr {
			return memRegion{}, false
		}
		return regions[i], true
	}
	sets := make([]*yara.Ruleset, len(rules))
	for i, r := range rules {
		sets[i] = r.rs
	}
	m := yara.NewMemoryScan(sets, func(addr uint64, b []byte) bool {
		// Only within the regions chosen above: others can be devices.
		r, ok := regionAt(addr)
		return ok && uint64(len(b)) <= r.end-addr && mem.read(addr, b)
	})
	left := min(int64(yaraMemPerProcess), yaraMemTotal-report.BytesScanned)
	for _, r := range regions {
		for at := r.start; at < r.end; {
			if left <= 0 {
				partial = true
				break
			}
			if lim.interrupted() {
				report.Truncated = true
				return ""
			}
			start := time.Now()
			core := min(uint64(yaraMemWindow), r.end-at, uint64(left))
			lead := min(uint64(yaraMemLead), at-r.start)
			tail := min(uint64(yaraMemOverlap), r.end-at-core)
			w := buf[:lead+core+tail]
			from := at - lead
			if !mem.read(from, w) && !readPages(mem, from, w) {
				partial = true
			}
			m.Window(int64(from), w, int(lead), int(core), lim.interrupted)
			at += core
			left -= int64(core)
			report.BytesScanned += int64(core)
			time.Sleep(min(time.Since(start), yaraMaxPause))
		}
	}
	// The PID must still be the process that was opened, or what was read
	// and the name it is reported under may not belong together.
	if !sameProcess(pid, created) {
		return skipGone
	}
	if lim.interrupted() {
		report.Truncated = true
		return ""
	}
	report.ProcessesScanned++
	if partial {
		report.ProcessesPartial++
	}
	where := fmt.Sprintf("%s (pid %d)", name, pid)
	var info *proto.EvidenceProcess
	for i, res := range m.Finish(yara.ScanOptions{MaxStrings: 10, Stop: lim.interrupted}) {
		noteNotEvaluated(report, rules[i], res, where)
		for _, match := range res.Matches {
			if len(report.ProcessMatches) >= yaraMaxFileMatches {
				report.Truncated = true
				return ""
			}
			if info == nil {
				info = describeEvidenceProcess(p)
			}
			pm := proto.YaraProcessMatch{RuleID: rules[i].id, Rule: match.Rule, PID: pid, Name: name, Exe: info.Exe,
				Username: info.Username, StartedAt: time.UnixMilli(created).UTC().Format(time.RFC3339Nano), Partial: partial}
			for _, s := range match.Strings {
				addr := uint64(s.Offset)
				r, _ := regionAt(addr)
				pm.Strings = append(pm.Strings, proto.YaraMemoryHit{ID: s.ID, Address: fmt.Sprintf("%#x", addr), Length: s.Length,
					Region: fmt.Sprintf("%#x-%#x", r.start, r.end), Perms: r.perms, Path: r.path})
			}
			report.ProcessMatches = append(report.ProcessMatches, pm)
		}
	}
	return ""
}

// readPages reads w page by page after reading it in one go failed. Pages
// that cannot be read become zeros, and make the result false.
func readPages(mem procMemory, addr uint64, w []byte) bool {
	ok := true
	page := uint64(os.Getpagesize())
	for len(w) > 0 {
		n := min(uint64(len(w)), page-addr%page)
		if !mem.read(addr, w[:n]) {
			clear(w[:n])
			ok = false
		}
		addr, w = addr+n, w[n:]
	}
	return ok
}

func openFailure(err error) string {
	if errors.Is(err, os.ErrPermission) {
		return skipProtected
	}
	return skipGone
}
