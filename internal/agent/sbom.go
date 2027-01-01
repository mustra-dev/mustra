package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Software bill of materials: the libraries inside installed software.
//
// The installed_apps sensor names what the package manager or the
// platform's uninstall list knows about. It cannot see the log4j-core jar
// inside a vendor's application server, the node_modules tree an Electron
// app ships, or the Go modules compiled into a binary, which is where most
// of the exposure behind the last decade's library advisories sat. This
// collector walks the disk for the manifests each ecosystem leaves behind
// and reports what it found as one SBOMReport.
//
// It is the most expensive thing the agent does on a schedule, so it is
// bounded on every axis: a time budget, a cap on directory entries
// visited, on components reported, on every file it reads and on archive
// nesting; it skips network and virtual filesystems; and it runs on one
// thread lowered to background CPU and I/O priority (sbom_<os>.go). It
// runs once a day by default and on an operator's request.

const (
	sbomDefaultInterval = 24 * time.Hour
	// sbomStartDelay keeps a fleet that restarts together (an upgrade)
	// from walking every disk at once, and the agent's own start quiet.
	sbomStartDelay   = 10 * time.Minute
	sbomLastScanFile = "sbom-last-scan"
)

// sbomLimits bounds one scan. Every limit that ends a scan early marks the
// report truncated, so a partial list is never presented as complete.
type sbomLimits struct {
	Budget        time.Duration
	MaxEntries    int
	MaxComponents int
	// MaxManifest is the largest manifest (package.json, METADATA,
	// pom.properties, *.deps.json, *.gemspec, a lock file) read, and the
	// most a Rust dependency list may expand to.
	MaxManifest int64
	// MaxArchive is the largest jar opened; only its central directory
	// and the entries of interest are read, never the whole file.
	MaxArchive int64
	// MaxNested is the largest archive inside an archive read into
	// memory, MaxNestedTotal the most read for one outer archive, and
	// MaxDepth how deep archives inside archives are followed.
	MaxNested      int64
	MaxNestedTotal int64
	MaxDepth       int
	// MaxBinary is the largest executable checked for Go build info or a
	// Rust dependency list.
	MaxBinary int64
	// MaxReportBytes keeps the published report well under the broker's
	// message size.
	MaxReportBytes int
}

var defaultSBOMLimits = sbomLimits{
	Budget:         15 * time.Minute,
	MaxEntries:     3_000_000,
	MaxComponents:  25_000,
	MaxManifest:    4 << 20,
	MaxArchive:     1 << 30,
	MaxNested:      64 << 20,
	MaxNestedTotal: 256 << 20,
	MaxDepth:       3,
	MaxBinary:      512 << 20,
	MaxReportBytes: 5 << 20,
}

// sbomSkipDirNames are directories never worth descending into wherever
// they sit: version-control metadata and bytecode caches hold no
// manifests.
var sbomSkipDirNames = map[string]bool{
	".git": true, ".hg": true, ".svn": true, "__pycache__": true, ".Trash": true, "$Recycle.Bin": true,
}

// sbomConfig is where to look. Empty Roots means the platform's defaults
// (sbomDefaultRoots); Exclude adds to the platform's default exclusions.
// Patterns use filepath.Match syntax against the whole path.
type sbomConfig struct {
	Roots   []string
	Exclude []string
	// HostExclude is what the host itself leaves out: its --sbom-exclude and
	// the agent's own data.
	HostExclude []string
	// ServerRoots says a client profile chose Roots, so one the host leaves
	// out, or on a network or virtual filesystem, is refused. The same root
	// given on the host is meant.
	ServerRoots bool
	// Images reads the images of running containers; nil leaves them out.
	Images *imageScanner
	// RetryImages reads those again that could not be read completely.
	RetryImages bool
}

// ParseSBOMPathList splits a configured list of paths: the platform's
// path-list separator (":" or ";") or commas.
func ParseSBOMPathList(s string) []string {
	var out []string
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == os.PathListSeparator || r == ',' }) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

var errSBOMStop = errors.New("sbom scan limit reached")

// sbomScanner is one scan's state. It is used from one goroutine.
type sbomScanner struct {
	ctx      context.Context
	lim      sbomLimits
	deadline time.Time
	exclude  []string
	// skipMount reports a directory that is the mount point of a network
	// or virtual filesystem.
	skipMount func(path string) bool

	// open and hasDir are how the parsers see files: the host's, or, for a
	// container image, only the entry of its archive being read (image).
	open            func(path string, max int64) (sbomFile, error)
	hasDir, hasFile func(path string) bool
	image           *imageReader

	entries    int
	comps      []proto.SBOMComponent
	seen       map[string]bool
	errs       []string
	errCount   int
	truncated  string
	npmOwners  map[string]string
	nestedRead int64
}

func newSBOMScanner(ctx context.Context, lim sbomLimits, exclude []string, skipMount func(string) bool) *sbomScanner {
	if skipMount == nil {
		skipMount = func(string) bool { return false }
	}
	return &sbomScanner{
		ctx: ctx, lim: lim, deadline: time.Now().Add(lim.Budget), exclude: exclude, skipMount: skipMount,
		seen: map[string]bool{}, npmOwners: map[string]string{}, open: openSBOMFile, hasDir: isDir, hasFile: exists,
	}
}

// sbomFile is a file a parser reads, whose size is known.
type sbomFile interface {
	io.ReaderAt
	io.Closer
	Size() int64
}

// errTooLarge is a file over the size its parser reads.
type errTooLarge struct {
	path string
	max  int64
}

func (e errTooLarge) Error() string {
	return fmt.Sprintf("%s: larger than %d bytes, skipped", e.path, e.max)
}

type hostFile struct {
	*os.File
	size int64
}

func (f hostFile) Size() int64 { return f.size }

func openSBOMFile(p string, max int64) (sbomFile, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && fi.Size() > max {
		err = errTooLarge{p, max}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return hostFile{f, fi.Size()}, nil
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func isDir(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// add records one component, once per (ecosystem, name, version, path).
func (s *sbomScanner) add(c proto.SBOMComponent) error {
	c.Name, c.Version = strings.TrimSpace(c.Name), strings.TrimSpace(c.Version)
	if c.Name == "" || c.Version == "" || len(c.Name) > 512 || len(c.Version) > 128 {
		return nil
	}
	key := c.Ecosystem + "\x00" + c.Name + "\x00" + c.Version + "\x00" + c.Path
	if s.seen[key] {
		return nil
	}
	if len(s.comps) >= s.lim.MaxComponents {
		s.truncate(fmt.Sprintf("more than %d components", s.lim.MaxComponents))
		return errSBOMStop
	}
	s.seen[key] = true
	if c.Kind == "" {
		c.Kind = "library"
	}
	if s.image != nil {
		s.image.found(&c)
	} else if c.Managed == "" {
		c.Managed = sbomManagedBy(c.Path)
	}
	s.comps = append(s.comps, c)
	return nil
}

func (s *sbomScanner) truncate(reason string) {
	if s.truncated == "" {
		s.truncated = reason
	}
}

// fail notes an unreadable path. Permission errors are expected on a
// desktop (other users' homes, protected folders) and only counted; the
// first few messages are kept for the console.
func (s *sbomScanner) fail(err error) {
	s.errCount++
	if len(s.errs) < 20 {
		s.errs = append(s.errs, truncate(err.Error(), 300))
	}
}

func (s *sbomScanner) excluded(path string) bool {
	p := path
	if runtime.GOOS == "windows" {
		p = strings.ToLower(p)
	}
	for _, pat := range s.exclude {
		if runtime.GOOS == "windows" {
			pat = strings.ToLower(pat)
		}
		if p == pat || strings.HasPrefix(p, strings.TrimRight(pat, `/\`)+string(filepath.Separator)) {
			return true
		}
		if strings.ContainsAny(pat, "*?[") {
			if ok, _ := filepath.Match(pat, p); ok {
				return true
			}
		}
	}
	return false
}

// walk scans one root. An exclusion that covers the root itself is set
// aside for it: a root someone configured under /tmp, say, is meant.
func (s *sbomScanner) walk(root string) error {
	all := s.exclude
	defer func() { s.exclude = all }()
	s.exclude = nil
	for _, pat := range all {
		probe := s.exclude
		s.exclude = []string{pat}
		covers := s.excluded(root)
		s.exclude = probe
		if !covers {
			s.exclude = append(s.exclude, pat)
		}
	}
	root = throughLink(root)
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if s.ctx.Err() != nil {
			s.truncate("cancelled")
			return errSBOMStop
		}
		s.entries++
		if s.entries%512 == 0 {
			if time.Now().After(s.deadline) {
				s.truncate("time budget of " + s.lim.Budget.String() + " reached")
				return errSBOMStop
			}
			// A breath between batches: the scan is never in a hurry, and
			// whatever the endpoint is doing is more important.
			time.Sleep(time.Millisecond)
		}
		if s.entries > s.lim.MaxEntries {
			s.truncate(fmt.Sprintf("more than %d files and directories", s.lim.MaxEntries))
			return errSBOMStop
		}
		if err != nil {
			if path != root || d == nil {
				s.fail(err)
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		if d.IsDir() {
			if path != root && (sbomSkipDirNames[name] || s.excluded(path) || s.skipMount(path)) {
				return fs.SkipDir
			}
			switch {
			case strings.HasSuffix(name, ".dist-info"):
				return s.stopOr(s.pythonDistInfo(path), fs.SkipDir)
			case name == "unplugged" && s.yarnUnplugged(path):
				return fs.SkipDir
			case strings.HasSuffix(name, ".egg-info"):
				return s.stopOr(s.pythonEggInfo(filepath.Join(path, "PKG-INFO"), path), fs.SkipDir)
			}
			return nil
		}
		// Symlinks are not followed: the target is scanned where it lives,
		// once, and a link loop cannot trap the walk.
		if !d.Type().IsRegular() {
			return nil
		}
		return s.stopOr(s.file(path, name, d), nil)
	})
}

// stopOr passes a limit through and otherwise continues with next.
func (s *sbomScanner) stopOr(err, next error) error {
	if errors.Is(err, errSBOMStop) {
		return errSBOMStop
	}
	if err != nil {
		s.fail(err)
	}
	return next
}

// file dispatches one regular file to the parser its name calls for.
func (s *sbomScanner) file(path, name string, d fs.DirEntry) error {
	lower := strings.ToLower(name)
	switch {
	case name == "package.json":
		if npmPackageDir(path) {
			return s.npmPackage(path)
		}
		return nil
	case name == "package-lock.json":
		return s.npmLock(path)
	case name == "yarn.lock":
		return s.yarnLock(path)
	case name == "pnpm-lock.yaml":
		return s.pnpmLock(path)
	case name == "installed.json" && filepath.Base(filepath.Dir(path)) == "composer":
		return s.composerInstalled(path)
	case strings.HasSuffix(lower, ".json") && filepath.Base(filepath.Dir(path)) == "conda-meta":
		return s.condaPackage(path)
	case strings.HasSuffix(lower, ".egg-info"):
		return s.pythonEggInfo(path, path)
	case strings.HasSuffix(lower, ".jar") || strings.HasSuffix(lower, ".war") || strings.HasSuffix(lower, ".ear"):
		return s.javaArchiveFile(path)
	case strings.HasSuffix(lower, ".deps.json"):
		return s.dotnetDeps(path)
	case strings.HasSuffix(lower, ".gemspec") && filepath.Base(filepath.Dir(path)) == "specifications":
		return s.rubyGemspec(path)
	}
	if s.image != nil && d.Type().IsRegular() && sbomExecBit(d) || s.image == nil && sbomMaybeExecutable(lower, d) {
		return s.binary(path, d)
	}
	return nil
}

// sbomResult is a finished scan.
func (s *sbomScanner) report(roots []string, started time.Time) proto.SBOMReport {
	sort.Slice(s.comps, func(i, j int) bool {
		a, b := s.comps[i], s.comps[j]
		if a.Ecosystem != b.Ecosystem {
			return a.Ecosystem < b.Ecosystem
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Version != b.Version {
			return a.Version < b.Version
		}
		return a.Path < b.Path
	})
	errs := s.errs
	if s.errCount > len(errs) {
		errs = append(errs, fmt.Sprintf("… and %d more paths that could not be read", s.errCount-len(errs)))
	}
	rep := proto.SBOMReport{
		ScannedAt: started.UTC(), DurationMS: time.Since(started).Milliseconds(), Roots: roots,
		FilesExamined: s.entries, Errors: errs, Components: s.comps,
	}
	if rep.Components == nil {
		rep.Components = []proto.SBOMComponent{}
	}
	if s.truncated != "" {
		rep.Truncated, rep.TruncatedReason = true, s.truncated
	}
	return rep
}

// fitSBOMReport trims the component list until the encoded report fits
// the size limit, marking it truncated when anything was cut.
// Images have room of their own (maxImageReport): neither crowds out the
// other.
func fitSBOMReport(rep proto.SBOMReport, maxBytes int) ([]byte, proto.SBOMReport, error) {
	images, err := json.Marshal(rep.Images)
	if err != nil {
		return nil, rep, err
	}
	maxBytes += len(images)
	for {
		raw, err := json.Marshal(rep)
		if err != nil {
			return nil, rep, err
		}
		if len(raw) <= maxBytes || len(rep.Components) == 0 {
			return raw, rep, nil
		}
		keep := int(float64(len(rep.Components)) * float64(maxBytes) / float64(len(raw)) * 0.95)
		if keep >= len(rep.Components) {
			keep = len(rep.Components) - 1
		}
		rep.Components = rep.Components[:max(keep, 0)]
		rep.Truncated = true
		if rep.TruncatedReason == "" {
			rep.TruncatedReason = "report larger than " + fmt.Sprint((maxBytes-len(images))>>20) + " MB"
		}
	}
}

// scanSBOM runs one complete scan on a dedicated OS thread at background
// priority, and returns the report. The thread is discarded afterwards
// (the goroutine ends still locked to it), so the lowered priority never
// leaks into the rest of the agent.
func scanSBOM(ctx context.Context, cfg sbomConfig, lim sbomLimits) proto.SBOMReport {
	done := make(chan proto.SBOMReport, 1)
	go func() {
		runtime.LockOSThread()
		lowerSBOMThreadPriority()
		started := time.Now()
		deadline := started.Add(lim.Budget)
		var images []*imageWork
		var imagesErr error
		if cfg.Images != nil {
			if images, imagesErr = cfg.Images.plan(ctx); unreadImages(images) {
				lim.Budget -= min(sbomImageBudget, lim.Budget/2)
			}
		}
		roots := cfg.Roots
		if len(roots) == 0 {
			roots = sbomDefaultRoots()
		}
		exclude := slices.Concat(sbomDefaultExcludes(), cfg.HostExclude, cfg.Exclude)
		s := newSBOMScanner(ctx, lim, exclude, sbomMountFilter())
		var used []string
		for _, root := range roots {
			root = filepath.Clean(root)
			if _, err := os.Stat(root); err != nil {
				continue
			}
			if cfg.ServerRoots {
				resolved, err := s.serverRoot(root, cfg.HostExclude)
				if err != nil {
					s.fail(err)
					continue
				}
				root = resolved
			}
			used = append(used, root)
			if err := s.walk(root); errors.Is(err, errSBOMStop) {
				break
			}
		}
		if imagesErr != nil {
			s.fail(imagesErr)
		}
		var read []proto.SBOMImage
		if images != nil {
			read = cfg.Images.run(ctx, images, deadline, cfg.RetryImages)
		}
		rep := s.report(used, started)
		rep.Images = read
		done <- rep
	}()
	return <-done
}

// serverRoot resolves a root a client profile chose and refuses it when the
// host excludes it or a folder above it. Links are resolved first, or a link
// would be a way around the exclusion.
func (s *sbomScanner) serverRoot(root string, hostExclude []string) (string, error) {
	resolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	host := &sbomScanner{exclude: hostExclude}
	for _, start := range []string{root, resolved} {
		for p := start; ; p = filepath.Dir(p) {
			if host.excluded(p) {
				return "", fmt.Errorf("%s: not scanned, this host excludes it", root)
			}
			if s.skipMount(p) {
				return "", fmt.Errorf("%s: not scanned, it is on a network or virtual filesystem", root)
			}
			if p == filepath.Dir(p) {
				break
			}
		}
	}
	return resolved, nil
}

// sbomScanRunning keeps two scans from overlapping.
var sbomScanRunning atomic.Bool

// runSBOMLoop scans on the interval, and when kicked by an operator's
// request. The time of the last finished scan is kept beside the identity
// database, so a restart does not mean a rescan.
func (a *Agent) runSBOMLoop(ctx context.Context, intervalCh <-chan time.Duration) {
	interval := a.sbomInterval()
	next := func() time.Duration { return a.untilSBOMScan(interval) }
	timer := time.NewTimer(next())
	defer timer.Stop()
	run := func(trigger string) {
		a.runSBOMScan(ctx, trigger)
		timer.Reset(next())
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			run("schedule")
		case <-a.sbomKick:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			run("request")
		case <-a.sbomReschedule:
			interval = a.sbomInterval()
			a.logger.Info("sbom interval changed by the client profile", "interval", interval)
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(next())
		case d, ok := <-intervalCh:
			if !ok {
				continue
			}
			a.logger.Info("sbom interval changed", "interval", d)
			interval = d
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(next())
		}
	}
}

// untilSBOMScan is how long to wait before the next scheduled scan.
func (a *Agent) untilSBOMScan(interval time.Duration) time.Duration {
	if interval < 0 {
		return 365 * 24 * time.Hour // scheduled scans off; requests still run
	}
	if raw, err := os.ReadFile(a.sbomLastScanPath()); err == nil {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(raw))); err == nil {
			// Never longer than the interval: a scan noted while the clock was
			// ahead would put off the next one until that date.
			return max(min(time.Until(t.Add(interval)), interval), sbomStartDelay)
		}
	}
	return sbomStartDelay
}

func (a *Agent) sbomLastScanPath() string {
	return filepath.Join(filepath.Dir(a.cfg.DataDir), sbomLastScanFile)
}

// runSBOMScan scans and publishes the report on the durable path: a scan
// costs minutes of disk, so its result must survive a dropped connection.
func (a *Agent) runSBOMScan(ctx context.Context, trigger string) {
	if !sbomScanRunning.CompareAndSwap(false, true) {
		return
	}
	defer sbomScanRunning.Store(false)
	a.logger.Info("sbom scan starting", "trigger", trigger)
	cfg := a.sbomConfig()
	cfg.RetryImages = trigger == "request"
	rep := scanSBOM(ctx, cfg, defaultSBOMLimits)
	if ctx.Err() != nil {
		// The agent is stopping, for an upgrade or with the machine. Nothing
		// was reported, so the next start must not wait out the interval.
		return
	}
	_ = os.WriteFile(a.sbomLastScanPath(), []byte(time.Now().UTC().Format(time.RFC3339)), 0o600)
	rep.Trigger = trigger
	raw, rep, err := fitSBOMReport(rep, defaultSBOMLimits.MaxReportBytes)
	if err != nil {
		a.logger.Error("marshal sbom report failed", "error", err)
		return
	}
	snap := proto.SensorSnapshot{AgentID: a.agentID, Sensor: proto.SensorSBOM, Timestamp: time.Now().UTC(), Data: raw}
	payload, err := json.Marshal(snap)
	if err != nil {
		a.logger.Error("marshal sbom snapshot failed", "error", err)
		return
	}
	if err := a.pub.PublishLatest(ctx, bnats.AgentSensor(a.agentID, string(proto.SensorSBOM)), payload); err != nil {
		a.logger.Error("publish sbom report failed", "error", err)
		return
	}
	a.logger.Info("sbom scan finished", "components", len(rep.Components), "images", len(rep.Images), "entries", rep.FilesExamined,
		"duration_ms", rep.DurationMS, "truncated", rep.TruncatedReason)
}

// sbomExcludes is the exclusions set on this host plus the agent's own data
// directory, whose outbox may hold copies of earlier reports.
func (a *Agent) sbomExcludes() []string {
	out := append([]string(nil), a.cfg.SBOMExclude...)
	if a.cfg.DataDir != "" {
		if dir, err := filepath.Abs(filepath.Dir(a.cfg.DataDir)); err == nil {
			out = append(out, dir)
		}
	}
	return out
}

// startSBOMScan answers the sbom_scan command: the scan runs in the
// background and its report arrives on the sensor subject. The reply only
// says it started.
func (a *Agent) startSBOMScan() proto.AgentCommandResult {
	if sbomScanRunning.Load() {
		return proto.AgentCommandResult{OK: true, Output: "a scan is already running; its report will arrive when it finishes"}
	}
	select {
	case a.sbomKick <- struct{}{}:
	default:
	}
	return proto.AgentCommandResult{OK: true, Output: "scan started"}
}
