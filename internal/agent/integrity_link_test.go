package agent

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/fsnotify/fsnotify"

	"github.com/mustra-dev/mustra/internal/proto"
)

// watchedLink is a folder that is reached through a link, as a /srv that was
// moved to another disk is.
func watchedLink(t *testing.T) (link, target string) {
	t.Helper()
	base := t.TempDir()
	target = filepath.Join(base, "disk2", "srv")
	if err := os.MkdirAll(filepath.Join(target, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"a", filepath.Join("sub", "b")} {
		if err := os.WriteFile(filepath.Join(target, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	link = filepath.Join(base, "srv")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	return link, target
}

// A watched folder that is itself a link was one entry in the list, and
// nothing in it was ever hashed.
func TestIntegrityReadsAWatchedFolderThatIsALink(t *testing.T) {
	link, target := watchedLink(t)
	inner := filepath.Join(target, "elsewhere")
	if err := os.Symlink(t.TempDir(), inner); err != nil {
		t.Fatal(err)
	}
	list, err := hashWatched(t.Context(), []string{link}, false, 100)
	if err != nil {
		t.Fatal(err)
	}
	byPath := map[string]proto.IntegrityFile{}
	for _, f := range list.files {
		byPath[f.Path] = f
	}
	if f := byPath[link]; f.SymlinkTarget != target || !f.Followed {
		t.Errorf("the link itself is %+v, want its target and that it was followed", f)
	}
	for _, p := range []string{filepath.Join(link, "a"), filepath.Join(link, "sub", "b")} {
		if byPath[p].Hash == "" {
			t.Errorf("%s was not hashed", p)
		}
	}
	// A link further down is still only a link.
	if f, ok := byPath[filepath.Join(link, "elsewhere")]; !ok || f.Followed {
		t.Errorf("a link inside the folder is %+v, want an entry that was not followed", f)
	}
	if len(list.files) != 4 {
		t.Errorf("%d entries, want 4: %+v", len(list.files), list.files)
	}
}

// /proc and the like hold files that never end, and whoever owns a watched
// folder can point it there.
func TestIntegrityFollowsNoLinkToASystemFilesystem(t *testing.T) {
	if _, err := os.Stat("/dev/null"); err != nil {
		t.Skip("no /dev here")
	}
	link := filepath.Join(t.TempDir(), "srv")
	if err := os.Symlink("/dev", link); err != nil {
		t.Skip("no symlinks here:", err)
	}
	list, err := hashWatched(t.Context(), []string{link}, false, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.files) != 1 || list.files[0].Followed {
		t.Errorf("a link to /dev was followed: %d entries", len(list.files))
	}
}

func TestWatcherWatchesAFolderThatIsALink(t *testing.T) {
	link, _ := watchedLink(t)
	old := watchConfig.Load()
	watchConfig.Store(&proto.WatchConfig{Paths: []string{link}})
	t.Cleanup(func() { watchConfig.Store(old) })
	if kqueueWatches {
		t.Skip("the descriptor budget may leave it out")
	}
	dirs := watchDirs()
	for _, want := range []string{filepath.Dir(link), link, filepath.Join(link, "sub")} {
		if !slices.Contains(dirs, want) {
			t.Errorf("%s is not watched", want)
		}
	}
	w, err := fsnotify.NewWatcher()
	if err != nil {
		t.Skip(err)
	}
	defer w.Close()
	for _, d := range []string{link, filepath.Join(link, "sub")} {
		if err := w.Add(d); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(link, "sub", "new")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if ev := <-w.Events; ev.Name != file {
		t.Errorf("event for %s, want %s", ev.Name, file)
	}
}
