//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The owner of the folder swaps the file between the check and the removal.
// Whatever they put there must survive, and what they did must be reported.
func TestRevealFileSwappedPath(t *testing.T) {
	defer func() { revealBeforeTake = func() {} }()
	sum := revealSum([]byte("secret"))
	for _, op := range []string{proto.RevealFileDelete, proto.RevealFileQuarantine} {
		run := func(name string, swap func(home, path string), check func(home, path string), want error) {
			t.Run(op+" "+name, func(t *testing.T) {
				kept, home := fileActionDirs(t)
				path := filepath.Join(home, "a.txt")
				putFile(t, path, "secret")
				revealBeforeTake = func() { swap(home, path) }
				_, err := revealFile(kept, proto.RevealFileJob{Op: op, ID: revealTestID, Path: path, SHA256: sum})
				if err != want {
					t.Errorf("got %v, want %v", err, want)
				}
				check(home, path)
				if op == proto.RevealFileQuarantine && want != nil {
					wantOnly(t, kept)
				}
			})
		}
		run("another file", func(home, path string) {
			os.Rename(path, filepath.Join(home, "kept"))
			putFile(t, path, "precious")
		}, func(home, path string) {
			wantContent(t, path, "precious")
			wantOnly(t, home, "a.txt", "kept")
		}, errRevealChanged)
		run("a link", func(home, path string) {
			putFile(t, filepath.Join(home, "target"), "precious")
			os.Remove(path)
			os.Symlink("target", path)
		}, func(home, path string) {
			wantContent(t, filepath.Join(home, "target"), "precious")
			if to, _ := os.Readlink(path); to != "target" {
				t.Errorf("the link is now %q", to)
			}
			wantOnly(t, home, "a.txt", "target")
		}, errRevealChanged)
		run("a folder", func(home, path string) {
			os.Remove(path)
			os.Mkdir(path, 0o755)
			putFile(t, filepath.Join(path, "in"), "precious")
		}, func(home, path string) {
			wantContent(t, filepath.Join(path, "in"), "precious")
			wantOnly(t, home, "a.txt")
		}, errRevealChanged)
		run("other content in the same file", func(home, path string) {
			putFile(t, path, "edited")
		}, func(home, path string) {
			wantContent(t, path, "edited")
			wantOnly(t, home, "a.txt")
		}, errRevealChanged)
		run("nothing", func(home, path string) { os.Remove(path) },
			func(home, path string) { wantOnly(t, home) }, errRevealGone)
		// The folder itself is replaced by a link: the file that was
		// checked is still the one removed, from the folder it was in.
		run("the folder", func(home, path string) {
			other := home + "-other"
			os.Mkdir(other, 0o755)
			putFile(t, filepath.Join(other, "a.txt"), "secret")
			os.Rename(home, home+"-was")
			os.Symlink(other, home)
		}, func(home, path string) {
			wantContent(t, filepath.Join(home+"-other", "a.txt"), "secret")
			wantOnly(t, home+"-was")
		}, nil)
	}
}

func TestRevealFileLinksOnTheWay(t *testing.T) {
	kept, home := fileActionDirs(t)
	real := filepath.Join(home, "real")
	os.Mkdir(real, 0o755)
	putFile(t, filepath.Join(real, "a.txt"), "secret")
	os.Symlink("real/a.txt", filepath.Join(home, "file-link"))
	if err := unix.Mkfifo(filepath.Join(home, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	try := func(path string) error {
		_, err := revealFile(kept, proto.RevealFileJob{Op: proto.RevealFileDelete, Path: path, SHA256: revealSum([]byte("secret"))})
		return err
	}
	for _, name := range []string{"file-link", "pipe"} {
		if err := try(filepath.Join(home, name)); err != errRevealNotPlain {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A folder others can write to, where anybody could have made the link.
	open := filepath.Join(home, "open")
	os.Mkdir(open, 0o755)
	os.Chmod(open, 0o777)
	os.Symlink(real, filepath.Join(open, "way"))
	if err := try(filepath.Join(open, "way", "a.txt")); err != errRevealPath {
		t.Errorf("through a link in an open folder: %v", err)
	}
	wantContent(t, filepath.Join(real, "a.txt"), "secret")
	// One only an administrator could have made is how macOS lays out /var.
	os.Symlink("real", filepath.Join(home, "way"))
	if err := try(filepath.Join(home, "way", "a.txt")); err != nil {
		t.Errorf("through a trusted link: %v", err)
	}
	wantOnly(t, real)
}

func TestRevealQuarantineIsPrivate(t *testing.T) {
	kept, home := fileActionDirs(t)
	os.Mkdir(kept, 0o777)
	os.Chmod(kept, 0o777)
	putFile(t, filepath.Join(home, "a.txt"), "secret")
	if _, err := revealFile(kept, proto.RevealFileJob{Op: proto.RevealFileQuarantine, ID: revealTestID,
		Path: filepath.Join(home, "a.txt"), SHA256: revealSum([]byte("secret"))}); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]os.FileMode{kept: 0o700, filepath.Join(kept, revealTestID): 0o600, filepath.Join(kept, revealTestID+".meta"): 0o600} {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %v", path, fi, err, want)
		}
	}
	os.RemoveAll(kept)
	os.Symlink(home, kept)
	if makeAdminDir(kept) == nil {
		t.Error("used a link as the quarantine folder")
	}
}
