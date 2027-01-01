package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fsnotify/fsnotify"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// Real-time file monitoring, endpoint half.
//
// The hash baseline in integrity.go answers "has this changed since last
// time". This answers "it changed just now", which is a different and
// complementary question: the baseline cannot miss a change made while the
// agent was down, and this cannot wait fifteen minutes to notice a dropper.
// Both run; neither replaces the other.
//
// Three things bound it, because an unbounded event feed is worse than no
// event feed:
//
//	The watch set is the integrity set, not the filesystem. Watching /
//	would produce a firehose of build artefacts and log rotations in which
//	the one interesting write is invisible.
//
//	Events are coalesced per path per flush. Writing a file produces
//	several inotify events; reporting a change four times teaches the
//	reader to skim.
//
//	Past a cap the events are counted rather than sent, and the count is
//	published. A package install touches hundreds of files under /etc in a
//	second, and the honest report of that is "412 more, suppressed", not
//	412 rows nobody reads.

const (
	// watchFlushInterval is how long events are gathered before publishing.
	// Long enough to coalesce an editor's write-rename-chmod dance into one
	// row; short enough that "real-time" still means something.
	watchFlushInterval = 5 * time.Second
	// maxWatchDirs caps inotify watch descriptors. The kernel's per-user
	// limit is finite and shared with everything else on the box, so an
	// agent that quietly consumed thousands would break the machine's other
	// software rather than its own.
	maxWatchDirs = 512
	// maxWatchFilesKqueue is the budget that matters on macOS and the BSDs,
	// where the cost is completely different from Linux.
	//
	// inotify watches a directory with one descriptor from a kernel pool.
	// kqueue has no such thing: fsnotify emulates directory watching by
	// opening a file descriptor for every *file* inside it. So a watch set
	// that costs six descriptors on Linux costs several hundred on a Mac —
	// /Library/LaunchDaemons alone is often more than a hundred plists —
	// and a launchd job's default descriptor limit is 256.
	//
	// The agent that hit this went quiet ninety seconds after starting.
	// Budgeting by directory, as this code originally did on every
	// platform, measures the wrong thing entirely.
	maxWatchFilesKqueue = 160
	// maxWatchDepth stops a deep tree under a watched root from expanding
	// into a watch per directory.
	maxWatchDepth = 6
	// maxEventsPerBatch is how many events one flush may carry in full.
	maxEventsPerBatch = 200
	// maxNewEntries bounds how much of a folder that was just made or moved
	// into the watch set is looked through.
	maxNewEntries = 5000
	// rewatchInterval re-scans for directories created since the last scan.
	// inotify watches an inode, not a name, so a directory created after
	// start is not watched until something adds it: watchNew, for one that
	// appears in a watched one, and this for the rest.
	rewatchInterval = 10 * time.Minute
	// integrityRepublishGap throttles the hash re-collection a burst of
	// events triggers. Without it, a package install would kick off a
	// full re-hash every five seconds for the length of the install.
	integrityRepublishGap = 2 * time.Minute
)

type fileWatcher struct {
	agent   *Agent
	watcher *fsnotify.Watcher

	mu         sync.Mutex
	pending    map[string]proto.FileEvent
	written    map[string]proto.FileEvent // the write of a pending path that went away after it
	suppressed int
	// The same for paths beside a watched file, which are kept in the local
	// history only and never use up the room of the watched ones.
	beside, besideMissed int
	since                time.Time

	lastIntegrityRepublish time.Time

	// How many directories are under watch, as counted by the last
	// rewatch. Cached because the flush used to recompute it by walking
	// every integrity root again — a full re-walk of /etc/ssh,
	// /etc/systemd/system and the rest every five seconds, precisely while
	// a package install was generating the events that triggered it.
	watching int
}

// runFileWatch starts the watcher and blocks until ctx is done. A platform
// or a kernel that will not give us a watcher is not fatal: the hash
// baseline still runs, and losing the real-time half quietly is much better
// than losing the agent.
func (a *Agent) runFileWatch(ctx context.Context) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		a.logger.Warn("real-time file monitoring unavailable; the hash baseline still runs", "error", err)
		return
	}
	defer w.Close()

	fw := &fileWatcher{
		agent: a, watcher: w,
		pending: map[string]proto.FileEvent{},
		since:   time.Now().UTC(),
	}
	a.logger.Info("real-time file monitoring started", "directories", fw.rewatch())

	flush := time.NewTicker(watchFlushInterval)
	defer flush.Stop()
	rescan := time.NewTicker(rewatchInterval)
	defer rescan.Stop()

	for {
		select {
		case <-ctx.Done():
			fw.stop(ctx)
			return
		case ev, ok := <-w.Events:
			if !ok {
				return
			}
			fw.record(ev)
		case err, ok := <-w.Errors:
			if !ok {
				return
			}
			// Overflow is the interesting one: the kernel dropped events
			// because we did not read them fast enough, which means the
			// batch we are about to publish is incomplete.
			a.logger.Warn("file watch error", "error", err)
			fw.mu.Lock()
			fw.suppressed++
			fw.mu.Unlock()
		case <-flush.C:
			fw.flush(ctx, false)
		case done := <-a.historyFlush["file_events"]:
			fw.flush(ctx, true)
			close(done)
		case <-rescan.C:
			fw.rewatch()
		case <-a.watchRefresh:
			// A new watch set from the server: add its directories now.
			a.logger.Info("integrity watch set changed; re-scanning", "directories", fw.rewatch())
		}
	}
}

// watchStopWait is how long a stopping watcher waits for another event. The
// library hands them over one at a time.
const watchStopWait = 100 * time.Millisecond

// stop sends what was gathered since the last flush, as procWatcher.stop. The
// hash sweep a flush starts is left to the next start, which runs one anyway.
func (fw *fileWatcher) stop(ctx context.Context) {
	fw.lastIntegrityRepublish = time.Now()
	last := time.After(time.Second) // however busy the files are
	for {
		select {
		case ev, ok := <-fw.watcher.Events:
			if ok {
				fw.record(ev)
				continue
			}
		case <-time.After(watchStopWait):
		case <-last:
		}
		fw.flush(context.WithoutCancel(ctx), false)
		return
	}
}

// watchDirs is the set of directories to watch: every watched directory in
// the integrity set, plus the parent of every watched file. inotify reports
// on a directory's entries, so watching a file's parent is how you learn
// that the file was replaced — which is exactly how most of them change.
func watchDirs() []string {
	seen := map[string]bool{}
	var out []string
	// On kqueue platforms every file in a watched directory costs a
	// descriptor, so the budget is counted in files rather than
	// directories. On Linux this stays zero and only maxWatchDirs applies.
	budget := 0
	if kqueueWatches {
		budget = maxWatchFilesKqueue
	}
	spent := 0

	add := func(p string) {
		if len(out) >= maxWatchDirs || seen[p] {
			return
		}
		if budget > 0 {
			cost := countEntries(p)
			// Always take the first directory, even an over-budget one:
			// watching part of the most important path beats watching
			// nothing because it happened to be listed first.
			if spent > 0 && spent+cost > budget {
				return
			}
			spent += cost
		}
		seen[p] = true
		out = append(out, p)
	}

	for _, root := range append(integrityPaths(), extraWatchPaths()...) {
		info, err := os.Lstat(root)
		if err != nil {
			continue // a path this OS does not have is not an error
		}
		walk := root
		if !info.IsDir() {
			add(filepath.Dir(root))
			var followed bool
			if walk, followed = watchedFolder(root); !followed {
				continue
			}
		}
		add(root)
		rootDepth := strings.Count(filepath.Clean(root), string(os.PathSeparator))
		_ = filepath.WalkDir(walk, func(path string, d fs.DirEntry, err error) error {
			if err != nil || !d.IsDir() {
				return nil
			}
			if len(out) >= maxWatchDirs {
				return filepath.SkipAll
			}
			if strings.Count(filepath.Clean(path), string(os.PathSeparator))-rootDepth > maxWatchDepth {
				return filepath.SkipDir
			}
			add(filepath.Clean(path)) // the root of a link ends in a separator
			return nil
		})
	}
	sort.Strings(out)
	return out
}

// countEntries is how many descriptors watching this directory will cost on
// a kqueue platform: one per entry, plus one for the directory itself.
func countEntries(dir string) int {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 1
	}
	return len(entries) + 1
}

// rewatch adds any directory not already watched, lets go of those that are no
// longer in the watch set, and returns the total.
// Adding one that is already watched is a no-op in fsnotify, so this is
// cheap enough to run on a timer.
func (fw *fileWatcher) rewatch() int {
	dirs := watchDirs()
	// First, because on macOS the ones to add may need their descriptors.
	for _, d := range fw.watcher.WatchList() {
		if _, wanted := slices.BinarySearch(dirs, d); !wanted {
			_ = fw.watcher.Remove(d) // fails when it is deleted, and then it is not watched
		}
	}
	added := 0
	for _, d := range dirs {
		if err := fw.watcher.Add(d); err != nil {
			// Running out of descriptors is not ordinary and must not be
			// swallowed: on a kqueue platform it means the watcher is about
			// to starve the rest of the agent — its NATS reconnect, its
			// sensor reads — of the descriptors they need. Stop adding and
			// say so, loudly, rather than taking the agent down quietly.
			if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) {
				fw.agent.logger.Error("file monitoring stopped adding watches: out of file descriptors",
					"watching", added, "wanted", len(dirs), "path", d)
				break
			}
			// A directory that vanished between the scan and the add, or one
			// we cannot read, is ordinary. Logging each would be noise.
			continue
		}
		added++
	}
	fw.mu.Lock()
	fw.watching = added
	fw.mu.Unlock()
	return added
}

func (fw *fileWatcher) record(ev fsnotify.Event) {
	op := opName(ev.Op)
	if op == "" {
		return
	}
	fw.note(ev.Name, op)
	if op == "create" {
		fw.watchNew(ev.Name)
	}
}

// watchNew starts watching a folder that has just appeared where the watch set
// covers it, and reports what is in it already: that was put there before
// anybody watched.
func (fw *fileWatcher) watchNew(dir string) {
	if fw.watcher == nil || !inWatchSet(dir) || slices.Contains(fw.watcher.WatchList(), dir) {
		return
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return
	}
	if kqueueWatches {
		fw.rewatch() // which keeps to the budget of descriptors
	}
	seen := 0
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if seen++; seen > maxNewEntries {
			fw.mu.Lock()
			fw.suppressed++
			fw.mu.Unlock()
			return filepath.SkipAll
		}
		if path != dir {
			fw.note(path, "create")
		}
		if d.IsDir() {
			if !inWatchSet(path) {
				return filepath.SkipDir
			}
			// Before its entries are read, so that none falls in between.
			if !kqueueWatches && len(fw.watcher.WatchList()) < maxWatchDirs {
				_ = fw.watcher.Add(path) // gone again, or the next rewatch tries it
			}
		}
		return nil
	})
	fw.mu.Lock()
	fw.watching = len(fw.watcher.WatchList())
	fw.mu.Unlock()
}

// inWatchSet reports whether watchDirs would list a folder.
func inWatchSet(dir string) bool {
	for _, root := range append(integrityPaths(), extraWatchPaths()...) {
		if rel, ok := below(dir, root); ok && strings.Count(rel, string(os.PathSeparator)) <= maxWatchDepth {
			return true
		}
	}
	return false
}

// below is what follows root in the name of root itself or of something in it.
func below(path, root string) (string, bool) {
	root = strings.TrimSuffix(root, string(os.PathSeparator))
	if len(path) < len(root) || !(path[:len(root)] == root || foldedPaths && strings.EqualFold(path[:len(root)], root)) {
		return "", false
	}
	rel := path[len(root):]
	return rel, rel == "" || rel[0] == os.PathSeparator
}

// foldedPaths: the system finds a file whatever the case of its name, so a
// watch set may spell one differently from the events about it.
const foldedPaths = runtime.GOOS == "windows" || runtime.GOOS == "darwin"

// watchedPath reports whether the watch set names a path or a folder it is
// in, or else something inside it. A file is watched through its folder,
// whose other files nobody asked about.
func watchedPath(path string) (watched, above bool) {
	for _, root := range append(integrityPaths(), extraWatchPaths()...) {
		if _, ok := below(path, root); ok {
			return true, false
		}
		if _, ok := below(root, path); ok {
			above = true
		}
	}
	return false, above
}

// onlyWatched is the events to report: those of the watch set, and a folder
// that went away or came back with what is watched in it.
func onlyWatched(events []proto.FileEvent) []proto.FileEvent {
	out := make([]proto.FileEvent, 0, len(events))
	for _, e := range events {
		if watched, above := watchedPath(e.Path); watched || above && e.Op != "write" && e.Op != "chmod" {
			out = append(out, e)
		}
	}
	return out
}

func (fw *fileWatcher) note(path, op string) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	// Coalesce per path. The last operation wins, except over a write:
	// detection rules and scans of changed files go by create and write, and
	// "write it, make it executable, run it, remove it" fits in one window.
	before, exists := fw.pending[path]
	if !exists {
		if watched, above := watchedPath(path); !watched && !above {
			if fw.beside >= maxEventsPerBatch {
				fw.besideMissed++
				return
			}
			fw.beside++
		} else if len(fw.pending)-fw.beside >= maxEventsPerBatch {
			fw.suppressed++
			return
		}
	}
	wasWritten := before.Op == "create" || before.Op == "write"
	switch op {
	case "chmod":
		if wasWritten {
			return
		}
	case "remove", "rename":
		if wasWritten {
			if fw.written == nil {
				fw.written = map[string]proto.FileEvent{}
			}
			fw.written[path] = before
		}
	default:
		delete(fw.written, path)
	}
	fw.pending[path] = proto.FileEvent{Path: path, Op: op, At: time.Now().UTC()}
}

// takeEvents empties the window: its events by path, a file's in the order
// they happened. The caller holds fw.mu.
func (fw *fileWatcher) takeEvents() []proto.FileEvent {
	events := make([]proto.FileEvent, 0, len(fw.pending))
	for _, m := range []map[string]proto.FileEvent{fw.written, fw.pending} {
		for _, e := range m {
			events = append(events, e)
		}
	}
	fw.pending, fw.written, fw.beside = map[string]proto.FileEvent{}, nil, 0
	// Stable, because a clock can give both events of a file the same time.
	sort.SliceStable(events, func(i, j int) bool { return events[i].Path < events[j].Path })
	return events
}

func opName(op fsnotify.Op) string {
	switch {
	case op.Has(fsnotify.Create):
		return "create"
	case op.Has(fsnotify.Remove):
		return "remove"
	case op.Has(fsnotify.Rename):
		return "rename"
	case op.Has(fsnotify.Write):
		return "write"
	case op.Has(fsnotify.Chmod):
		return "chmod"
	default:
		return ""
	}
}

// flush publishes what the window saw. A window that saw nothing is
// recorded at most once every quietMarkerEvery, spanning the whole quiet
// period, unless force asks for it now (a check reading the history).
func (fw *fileWatcher) flush(ctx context.Context, force bool) {
	fw.mu.Lock()
	if len(fw.pending) == 0 && fw.suppressed == 0 {
		now := time.Now().UTC()
		if force || now.Sub(fw.since) >= quietMarkerEvery {
			fw.agent.saveDeployHistory("file_events", fw.since, now, nil, fw.watching > 0, fw.watcher.WatchList())
			fw.since = now
		}
		fw.mu.Unlock()
		return
	}
	watching := fw.watching
	all, missed := fw.takeEvents(), fw.suppressed+fw.besideMissed
	batch := proto.FileEventBatch{
		AgentID: fw.agent.agentID, Events: onlyWatched(all),
		Suppressed: fw.suppressed, Since: fw.since, Until: time.Now().UTC(),
	}
	fw.suppressed, fw.besideMissed = 0, 0
	fw.since = batch.Until
	fw.mu.Unlock()

	batch.Watching = watching
	// All of it: this history covers whole folders, and a deployment check may
	// ask about any file in them.
	fw.agent.saveDeployHistory("file_events", batch.Since, batch.Until, all, missed == 0 && batch.Watching > 0, fw.watcher.WatchList())
	if len(batch.Events) == 0 && batch.Suppressed == 0 {
		return
	}

	payload, err := json.Marshal(batch)
	if err != nil {
		fw.agent.logger.Error("marshal file event batch failed", "error", err)
		return
	}
	if err := fw.agent.pub.Publish(ctx, bnats.AgentFileEvents(fw.agent.agentID), payload); err != nil {
		fw.agent.logger.Error("publish file events failed", "error", err)
		return
	}

	// The point of noticing in real time is not the event row: it is that
	// the hash sweep can now happen *now* rather than at the next interval.
	// This is what turns file integrity monitoring from a thing that tells
	// you about yesterday into one that tells you about this minute — and
	// the server's diff, notification and IOC matching all come along for
	// free because they already run on that snapshot.
	if time.Since(fw.lastIntegrityRepublish) < integrityRepublishGap {
		return
	}
	fw.lastIntegrityRepublish = time.Now()
	go fw.agent.collectAndPublishSensor(context.WithoutCancel(ctx), proto.SensorIntegrity,
		func(ctx context.Context) (any, error) { return collectIntegrity(ctx) })
}
