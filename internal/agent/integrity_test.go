package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The server records a file missing from a list as removed, so a list cut
// short by the time limit must not be sent as if it were complete.
func TestCollectionCutShortIsNotAList(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if files, err := collectIntegrity(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("integrity: %d files, %v", len(files.files), err)
	}
	if certs, err := collectCertificates(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("certificates: %d, %v", len(certs), err)
	}
	// Hashing thousands of files, or asking every listening port, takes longer
	// than most sensors get.
	for _, kind := range []proto.SensorKind{proto.SensorIntegrity, proto.SensorCertificates} {
		if got := sensorTimeout(kind); got < 2*time.Minute {
			t.Errorf("%s gets only %s", kind, got)
		}
	}
}

// Beyond the limit the list says where it ends: the server cannot tell a file
// pushed off the end from one that was deleted.
func TestIntegrityListSaysWhereItWasCut(t *testing.T) {
	dir := t.TempDir()
	write := func(name string) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for i := range 6 {
		write(fmt.Sprintf("b/%d", i))
	}
	first, single := write("a/0"), write("single")
	write("c/0")
	a, b, c, gone := filepath.Join(dir, "a"), filepath.Join(dir, "b"), filepath.Join(dir, "c"), filepath.Join(dir, "gone")
	roots := []string{a, b, gone, c, single, a}
	hash := func(limit int) integrityList {
		t.Helper()
		l, err := hashWatched(t.Context(), roots, false, limit)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for _, limit := range []int{8, 9} { // the file named itself does not count against the others
		if l := hash(limit); l.cut != nil || len(l.files) != 9 {
			t.Errorf("limit %d of 8 files in folders: %d files, cut %+v", limit, len(l.files), l.cut)
		}
	}
	l := hash(4)
	if l.cut == nil || len(l.files) != 5 {
		t.Fatalf("%d files, cut %+v", len(l.files), l.cut)
	}
	if want := filepath.Join(b, "2"); l.cut.Root != b || l.cut.After != want || l.cut.Left != 4 || !slices.Equal(l.cut.Done, []string{a, gone, single}) {
		t.Errorf("cut %+v", l.cut)
	}
	for _, f := range l.files {
		if !l.cut.Covers(f.Path) {
			t.Errorf("%s is listed and not covered", f.Path)
		}
	}
	if !l.cut.Covers(first+"x") || l.cut.Covers(filepath.Join(b, "3")) || l.cut.Covers(filepath.Join(c, "0")) {
		t.Errorf("covers the wrong files: %+v", l.cut)
	}
	if l := hash(1); l.cut == nil || l.cut.Root != b || l.cut.After != "" || l.cut.Covers(filepath.Join(b, "0")) {
		t.Errorf("cut at the start of a folder: %+v", l.cut)
	}
	// Older servers read the bare list.
	raw, err := json.Marshal(any(l))
	var bare []proto.IntegrityFile
	if err != nil || json.Unmarshal(raw, &bare) != nil || len(bare) != 5 {
		t.Errorf("%v: %s", err, raw)
	}
}

// A file watched by its own name can also lie in a folder of which the limit
// leaves a part out.
func TestNamedFileInACutFolderIsHashed(t *testing.T) {
	dir := t.TempDir()
	for i := range 4 {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprint(i)), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	named := filepath.Join(dir, "3")
	for _, roots := range [][]string{{dir, named}, {named, dir}} {
		l, err := hashWatched(t.Context(), roots, false, 2)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(l.files, func(f proto.IntegrityFile) bool { return f.Path == named }) {
			t.Errorf("roots %v: %s is not in the list %+v, cut %+v", roots, named, l.files, l.cut)
		}
		if l.cut == nil || !l.cut.Covers(named) {
			t.Errorf("roots %v: cut %+v", roots, l.cut)
		}
	}
}

// The server tells a list made with an older watch set by its revision. No
// watch set is a revision too, and any other sensor names none.
func TestIntegrityListNamesItsWatchSet(t *testing.T) {
	was := watchConfig.Load()
	t.Cleanup(func() { watchConfig.Store(was) })
	for _, rev := range []string{"", "abc123"} {
		watchConfig.Store(&proto.WatchConfig{Revision: rev, Paths: []string{t.TempDir()}})
		list, err := collectIntegrity(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if snap := sensorSnapshot("a", proto.SensorIntegrity, list, []byte("[]")); snap.WatchRevision == nil || *snap.WatchRevision != rev {
			t.Errorf("a list made with %q names %v", rev, snap.WatchRevision)
		}
	}
	if snap := sensorSnapshot("a", proto.SensorPatches, []string{}, []byte("[]")); snap.WatchRevision != nil {
		t.Error("another sensor names a watch set")
	}
}
