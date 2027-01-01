package agent

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	bolt "go.etcd.io/bbolt"

	"github.com/mustra-dev/mustra/internal/proto"
)

// watchAlso adds paths to the watch set for the length of a test.
func watchAlso(t *testing.T, paths ...string) {
	t.Helper()
	old := watchConfig.Load()
	t.Cleanup(func() { watchConfig.Store(old) })
	watchConfig.Store(&proto.WatchConfig{Paths: paths})
}

// fullPath spells a made-up path as the system does: on Windows one without a
// drive is not a full path, and is no part of a watch set.
func fullPath(p string) string {
	if runtime.GOOS == "windows" {
		return "C:" + filepath.FromSlash(p)
	}
	return p
}

func newTestWatcher() *fileWatcher {
	return &fileWatcher{pending: map[string]proto.FileEvent{}, since: time.Now().UTC()}
}

// Writing a file produces several events. Reporting the change four times
// teaches the reader to skim, so one path is one row per flush.
func TestRecordCoalescesPerPath(t *testing.T) {
	fw := newTestWatcher()
	for _, op := range []fsnotify.Op{fsnotify.Create, fsnotify.Write, fsnotify.Write, fsnotify.Chmod} {
		fw.record(fsnotify.Event{Name: "/etc/cron.d/job", Op: op})
	}
	if len(fw.pending) != 1 {
		t.Fatalf("got %d pending events, want 1", len(fw.pending))
	}
	// Rules and scans of changed files go by create and write, so the chmod
	// that usually follows must not take their place.
	if got := fw.pending["/etc/cron.d/job"].Op; got != "write" {
		t.Errorf("op = %q, want the write, not the chmod after it", got)
	}
}

func windowOps(fw *fileWatcher, path string) []string {
	var ops []string
	for _, e := range fw.takeEvents() {
		if e.Path == path {
			ops = append(ops, e.Op)
		}
	}
	return ops
}

// What happened to a file inside one window must not depend on what happened
// to it last: a file that was written and is gone again was still written.
func TestRecordKeepsThatAFileWasWritten(t *testing.T) {
	const path = "/etc/cron.d/job"
	for _, c := range []struct {
		name string
		ops  []fsnotify.Op
		want []string
	}{
		{"written, then made executable", []fsnotify.Op{fsnotify.Write, fsnotify.Chmod}, []string{"write"}},
		{"only its mode", []fsnotify.Op{fsnotify.Chmod, fsnotify.Chmod}, []string{"chmod"}},
		{"mode, then written", []fsnotify.Op{fsnotify.Chmod, fsnotify.Write}, []string{"write"}},
		{"dropped and removed", []fsnotify.Op{fsnotify.Create, fsnotify.Write, fsnotify.Remove}, []string{"write", "remove"}},
		{"dropped, made executable, moved away", []fsnotify.Op{fsnotify.Create, fsnotify.Chmod, fsnotify.Rename}, []string{"create", "rename"}},
		{"removed and made again", []fsnotify.Op{fsnotify.Remove, fsnotify.Create}, []string{"create"}},
		{"written, removed, written again", []fsnotify.Op{fsnotify.Write, fsnotify.Remove, fsnotify.Create}, []string{"create"}},
		{"only removed", []fsnotify.Op{fsnotify.Remove}, []string{"remove"}},
	} {
		fw := newTestWatcher()
		for _, op := range c.ops {
			fw.record(fsnotify.Event{Name: path, Op: op})
		}
		if got := windowOps(fw, path); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
		if got := windowOps(fw, path); len(got) != 0 {
			t.Errorf("%s: the next window starts with %v", c.name, got)
		}
	}
}

// The failure this guards against is a package install touching hundreds of
// files under /etc and drowning the feed. Past the cap the events are
// counted, not sent — and the count is kept so the window is never
// reported as quiet.
func TestRecordCapsABurstAndCountsTheRest(t *testing.T) {
	watchAlso(t, fullPath("/etc/f"))
	fw := newTestWatcher()
	const burst = maxEventsPerBatch + 50
	for i := 0; i < burst; i++ {
		fw.record(fsnotify.Event{Name: filepath.Join(fullPath("/etc/f"), string(rune('a'+i%26)), string(rune(i))), Op: fsnotify.Create})
	}
	if len(fw.pending) > maxEventsPerBatch {
		t.Fatalf("pending = %d, want no more than %d", len(fw.pending), maxEventsPerBatch)
	}
	if fw.suppressed == 0 {
		t.Fatal("events past the cap were dropped silently; the count must survive")
	}
	if len(fw.pending)+fw.suppressed != burst {
		t.Errorf("%d kept + %d suppressed = %d, want every event accounted for (%d)",
			len(fw.pending), fw.suppressed, len(fw.pending)+fw.suppressed, burst)
	}
}

// A path already pending must not be turned away by the cap: it costs no
// new slot, and refusing it would freeze the batch's view of that file at
// its first operation.
func TestRecordStillUpdatesAKnownPathAtTheCap(t *testing.T) {
	watchAlso(t, fullPath("/etc/f"))
	fw := newTestWatcher()
	for i := 0; i < maxEventsPerBatch; i++ {
		fw.record(fsnotify.Event{Name: filepath.Join(fullPath("/etc/f"), string(rune(i))), Op: fsnotify.Create})
	}
	known := filepath.Join(fullPath("/etc/f"), string(rune(0)))
	fw.record(fsnotify.Event{Name: known, Op: fsnotify.Remove})
	if fw.pending[known].Op != "remove" {
		t.Errorf("op = %q, want remove — a known path must still update at the cap", fw.pending[known].Op)
	}
	if fw.suppressed != 0 {
		t.Errorf("updating a known path counted as suppression (%d)", fw.suppressed)
	}
}

func TestOpNameIgnoresWhatItCannotName(t *testing.T) {
	if got := opName(0); got != "" {
		t.Errorf("an empty op should be ignored, got %q", got)
	}
	for op, want := range map[fsnotify.Op]string{
		fsnotify.Create: "create", fsnotify.Write: "write",
		fsnotify.Remove: "remove", fsnotify.Rename: "rename", fsnotify.Chmod: "chmod",
	} {
		if got := opName(op); got != want {
			t.Errorf("opName(%v) = %q, want %q", op, got, want)
		}
	}
}

// The watch set must be the integrity set, not the filesystem: watching /
// would bury the one interesting write under build artefacts and log
// rotation. It must also stay inside the descriptor budget.
func TestWatchDirsIsBoundedAndReal(t *testing.T) {
	dirs := watchDirs()
	if len(dirs) > maxWatchDirs {
		t.Fatalf("watching %d directories, over the %d cap", len(dirs), maxWatchDirs)
	}
	for _, d := range dirs {
		// Stat rather than Lstat: the watcher opens the path, which follows
		// symlinks, and on macOS /etc is one (to /private/etc).
		info, err := os.Stat(d)
		if err != nil {
			t.Errorf("watch list contains %q, which does not exist", d)
			continue
		}
		if !info.IsDir() {
			t.Errorf("watch list contains %q, which is not a directory", d)
		}
	}
	if runtime.GOOS == "linux" && len(dirs) == 0 {
		t.Error("no directories to watch on a Linux box; the integrity set should have matched something")
	}
}

// A watched *file* is watched through its parent directory, because that is
// how a replacement (write to temp, rename over) is seen at all.
func TestWatchDirsWatchesAFilesParent(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("checks a Linux integrity path")
	}
	if _, err := os.Lstat("/etc/passwd"); err != nil {
		t.Skip("no /etc/passwd here")
	}
	for _, d := range watchDirs() {
		if d == "/etc" {
			return
		}
	}
	t.Error("/etc is not watched, so a replacement of /etc/passwd would be missed")
}

// The macOS incident in one test.
//
// fsnotify emulates a directory watch on kqueue by opening a descriptor per
// file inside it, and a launchd job gets 256 by default. Budgeting by
// directory — which is all this code did — measured the wrong thing, and the
// agent went quiet ninety seconds after starting. The Linux budget is
// unaffected, because an inotify watch does not consume a process
// descriptor at all.
func TestWatchBudgetCountsWhatThePlatformActuallySpends(t *testing.T) {
	root := t.TempDir()
	// Two directories, one of them far more expensive than the other on a
	// kqueue platform and identical to it on Linux.
	cheap := filepath.Join(root, "a-cheap")
	pricey := filepath.Join(root, "b-pricey")
	for _, d := range []string{cheap, pricey} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < maxWatchFilesKqueue*2; i++ {
		if err := os.WriteFile(filepath.Join(pricey, fmt.Sprintf("f%d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := countEntries(pricey); got <= maxWatchFilesKqueue {
		t.Fatalf("the expensive directory costs %d, which is not over the budget the test needs", got)
	}
	if got := countEntries(cheap); got != 1 {
		t.Errorf("an empty directory costs %d, want 1 (itself)", got)
	}
	// A directory that cannot be read must not read as free — that would
	// let an unreadable tree past a budget it should be charged against.
	if got := countEntries(filepath.Join(root, "does-not-exist")); got < 1 {
		t.Errorf("an unreadable directory costs %d, want at least 1", got)
	}
}

// A directory taken out of the watch set stops being reported.
func TestRewatchLetsGoOfRemovedDirectories(t *testing.T) {
	kept, dropped := t.TempDir(), t.TempDir()
	old := watchConfig.Load()
	defer watchConfig.Store(old)
	w, err := fsnotify.NewWatcher()
	if err != nil {
		t.Skip(err)
	}
	defer w.Close()
	fw := &fileWatcher{agent: &Agent{logger: slog.New(slog.DiscardHandler)}, watcher: w, pending: map[string]proto.FileEvent{}}
	watchConfig.Store(&proto.WatchConfig{Paths: []string{kept, dropped}})
	fw.rewatch()
	if l := w.WatchList(); !slices.Contains(l, kept) || !slices.Contains(l, dropped) {
		t.Skip("over the budget of directories here")
	}
	watchConfig.Store(&proto.WatchConfig{Paths: []string{kept}})
	n := fw.rewatch()
	if l := w.WatchList(); !slices.Contains(l, kept) || slices.Contains(l, dropped) || len(l) != n {
		t.Errorf("watching %q (%d)", l, n)
	}
}

// inotify watches the folders there are. One made inside a watched one, or a
// watched one that did not exist yet, has to be added when it appears: a unit's
// drop-in folder and the file in it are made in the same second.
func TestNewFoldersAreWatchedAtOnce(t *testing.T) {
	if kqueueWatches {
		t.Skip("goes by the descriptor budget there")
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	watched, later, beside := filepath.Join(root, "units"), filepath.Join(root, "later"), filepath.Join(root, "beside")
	if err := os.Mkdir(watched, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "file") // which has its folder watched, but not what is in it
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	old := watchConfig.Load()
	defer watchConfig.Store(old)
	watchConfig.Store(&proto.WatchConfig{Paths: []string{watched, later, file}})
	w, err := fsnotify.NewWatcher()
	if err != nil {
		t.Skip(err)
	}
	defer w.Close()
	fw := &fileWatcher{agent: helpAgent(t), watcher: w, pending: map[string]proto.FileEvent{}, since: time.Now()}
	fw.rewatch()
	before := fw.watching
	write := func(path string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	deep := filepath.Join(watched, "a.service.d", "more")
	write(filepath.Join(deep, "first"))
	write(filepath.Join(later, "first"))
	write(filepath.Join(beside, "first"))
	settle := func() {
		for {
			select {
			case ev := <-w.Events:
				fw.record(ev)
			case <-time.After(200 * time.Millisecond):
				return
			}
		}
	}
	settle()
	write(filepath.Join(deep, "second")) // now that it is watched
	settle()
	for _, path := range []string{filepath.Join(deep, "first"), filepath.Join(deep, "second"), filepath.Join(later, "first")} {
		if op := fw.pending[path].Op; op != "create" && op != "write" {
			t.Errorf("%s: op %q, want it reported as written", path, op)
		}
	}
	if _, ok := fw.pending[filepath.Join(beside, "first")]; ok {
		t.Error("a folder outside the watch set was watched")
	}
	if fw.watching != before+3 {
		t.Errorf("watching %d, want %d", fw.watching, before+3)
	}
}

// eventsPublished is what a watcher sent, and what it kept for checks.
func eventsPublished(t *testing.T, a *Agent) (sent []proto.FileEventBatch) {
	t.Helper()
	queued, err := a.store.PeekBatch(100)
	if err != nil {
		t.Fatal(err)
	}
	var keys [][]byte
	for _, e := range queued {
		var b proto.FileEventBatch
		if err := json.Unmarshal(e.Msg.Payload, &b); err != nil {
			t.Fatal(err)
		}
		sent, keys = append(sent, b), append(keys, e.Key)
	}
	if err := a.store.DeleteKeys(keys); err != nil {
		t.Fatal(err)
	}
	return sent
}

// A file is watched through its folder. That must not report every other file
// there: watching /etc/hosts is not watching /etc.
func TestWatchingAFileReportsOnlyThatFile(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	app := filepath.Join(root, "app")
	if err := os.Mkdir(app, 0o755); err != nil {
		t.Fatal(err)
	}
	named, other := filepath.Join(app, "named.conf"), filepath.Join(app, "other.log")
	if err := os.WriteFile(named, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	watchAlso(t, named)
	w, err := fsnotify.NewWatcher()
	if err != nil {
		t.Skip(err)
	}
	defer w.Close()
	a := helpAgent(t)
	fw := &fileWatcher{agent: a, watcher: w, pending: map[string]proto.FileEvent{}, since: time.Now().UTC(), lastIntegrityRepublish: time.Now()}
	if fw.rewatch(); !slices.Contains(w.WatchList(), app) {
		t.Skip("over the budget of directories here")
	}
	settle := func() {
		for {
			select {
			case ev := <-w.Events:
				fw.record(ev)
			case <-time.After(200 * time.Millisecond):
				fw.flush(t.Context(), false)
				return
			}
		}
	}
	if err := os.WriteFile(other, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	settle()
	for _, b := range eventsPublished(t, a) {
		for _, e := range b.Events {
			if strings.HasPrefix(e.Path, root) {
				t.Errorf("reported %s of %s, which is not watched", e.Op, e.Path)
			}
		}
	}
	// A replacement by rename is how most of them change.
	if err := os.Rename(other, named); err != nil {
		t.Fatal(err)
	}
	settle()
	var got []string
	for _, b := range eventsPublished(t, a) {
		for _, e := range b.Events {
			if strings.HasPrefix(e.Path, root) {
				got = append(got, e.Op+" "+filepath.Base(e.Path))
			}
		}
	}
	if len(got) != 1 || !strings.HasSuffix(got[0], " named.conf") {
		t.Errorf("after replacing the watched file: %q", got)
	}
	// Its folder going away takes it along.
	if err := os.RemoveAll(app); err != nil {
		t.Fatal(err)
	}
	settle()
	got = nil
	for _, b := range eventsPublished(t, a) {
		for _, e := range b.Events {
			got = append(got, e.Path)
		}
	}
	if !slices.Contains(got, named) || !slices.Contains(got, app) {
		t.Errorf("after removing the folder: %q", got)
	}
	// A deployment check reads the local history, which speaks for the folder.
	var kept strings.Builder
	if err := a.store.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(deployHistoryBucket).Bucket([]byte("file_events")).ForEach(func(_, v []byte) error {
			kept.Write(v)
			return nil
		})
	}); err != nil || !strings.Contains(kept.String(), "other.log") {
		t.Errorf("the local history lost the folder's other files: %v %s", err, kept.String())
	}
}

// What nobody watches must not use up the room of what is watched.
func TestABusyFolderDoesNotCrowdOutTheWatchedFile(t *testing.T) {
	named := fullPath("/srv/busy/named.conf")
	watchAlso(t, named)
	fw := newTestWatcher()
	for i := range maxEventsPerBatch * 2 {
		fw.record(fsnotify.Event{Name: fullPath(fmt.Sprintf("/srv/busy/%d", i)), Op: fsnotify.Write})
	}
	fw.record(fsnotify.Event{Name: named, Op: fsnotify.Write})
	if fw.suppressed != 0 || fw.pending[named].Op != "write" {
		t.Errorf("%d suppressed, the watched file: %+v", fw.suppressed, fw.pending[named])
	}
	if got := onlyWatched(fw.takeEvents()); len(got) != 1 {
		t.Errorf("reported %+v", got)
	}
}
