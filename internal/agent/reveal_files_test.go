package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

const revealTestID = "rq-0123456789"

// fileActionDirs returns a quarantine folder and a "user's" folder, by the
// path the system itself gives them (macOS keeps the temporary directory
// behind a link, Windows may name it in short form).
func fileActionDirs(t *testing.T) (quarantine, home string) {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	home = filepath.Join(dir, "home")
	if err := os.Mkdir(home, 0o755); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "quarantine"), home
}

func putFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o640); err != nil {
		t.Fatal(err)
	}
}

func wantContent(t *testing.T, path, content string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil || string(got) != content {
		t.Errorf("%s: %q, %v; want %q", path, got, err, content)
	}
}

func wantOnly(t *testing.T, dir string, names ...string) {
	t.Helper()
	list, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range list {
		got = append(got, e.Name())
	}
	if strings.Join(got, " ") != strings.Join(names, " ") {
		t.Errorf("%s holds %v, want %v", dir, got, names)
	}
}

func TestRevealFileQuarantineAndRestore(t *testing.T) {
	if !canQuarantine(t) {
		t.Skip("needs an administrator")
	}
	kept, home := fileActionDirs(t)
	path := filepath.Join(home, "cards.csv")
	putFile(t, path, "secret")
	when := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
	before, _ := os.Stat(path)
	sum := revealSum([]byte("secret"))
	do := func(op string) error {
		_, err := revealFile(kept, proto.RevealFileJob{Op: op, ID: revealTestID, Path: path, SHA256: sum})
		return err
	}
	if err := do(proto.RevealFileQuarantine); err != nil {
		t.Fatal(err)
	}
	wantOnly(t, home)
	wantContent(t, filepath.Join(kept, revealTestID), "secret")

	// Somebody saved a new file under the old name: it is not overwritten.
	putFile(t, path, "new")
	if err := do(proto.RevealFileRestore); err != errRevealTaken {
		t.Errorf("restore over a file: %v", err)
	}
	wantContent(t, path, "new")
	wantOnly(t, home, "cards.csv")
	wantContent(t, filepath.Join(kept, revealTestID), "secret")
	os.Remove(path)

	if err := do(proto.RevealFileRestore); err != nil {
		t.Fatal(err)
	}
	wantContent(t, path, "secret")
	wantOnly(t, home, "cards.csv")
	wantOnly(t, kept)
	after, _ := os.Stat(path)
	if !after.ModTime().Equal(when) || after.Mode() != before.Mode() {
		t.Errorf("restored with %v %v, was %v %v", after.ModTime(), after.Mode(), when, before.Mode())
	}

	if err := do(proto.RevealFileQuarantine); err != nil {
		t.Fatal(err)
	}
	if _, err := revealFile(kept, proto.RevealFileJob{Op: proto.RevealFileDiscard, ID: revealTestID, SHA256: revealSum([]byte("other"))}); err == nil {
		t.Error("discarded a file that was not the one asked for")
	}
	if err := do(proto.RevealFileDiscard); err != nil {
		t.Fatal(err)
	}
	wantOnly(t, kept)
	if err := do(proto.RevealFileRestore); err == nil {
		t.Error("restored a file that is gone")
	}
}

func TestRevealFileRefusals(t *testing.T) {
	kept, home := fileActionDirs(t)
	path := filepath.Join(home, "a.txt")
	putFile(t, path, "secret")
	sum := revealSum([]byte("secret"))
	ops := []string{proto.RevealFileDelete}
	if canQuarantine(t) {
		ops = append(ops, proto.RevealFileQuarantine)
	}
	for _, op := range ops {
		try := func(path, sum string) error {
			_, err := revealFile(kept, proto.RevealFileJob{Op: op, ID: revealTestID, Path: path, SHA256: sum})
			return err
		}
		if err := try(path, revealSum([]byte("was"))); err != errRevealChanged {
			t.Errorf("%s of a changed file: %v", op, err)
		}
		if err := try(filepath.Join(home, "none"), sum); err != errRevealGone {
			t.Errorf("%s of a file that is gone: %v", op, err)
		}
		if err := try(home, sum); err != errRevealNotPlain {
			t.Errorf("%s of a folder: %v", op, err)
		}
		second := filepath.Join(home, "b.txt")
		if err := os.Link(path, second); err != nil {
			t.Fatal(err)
		}
		if err := try(path, sum); err != errRevealLinked {
			t.Errorf("%s of a file with two names: %v", op, err)
		}
		os.Remove(second)
	}
	wantContent(t, path, "secret")
	wantOnly(t, home, "a.txt")
	if canQuarantine(t) {
		wantOnly(t, kept)
	}

	for name, job := range map[string]proto.RevealFileJob{
		"no hash":       {Op: "delete", Path: path},
		"relative path": {Op: "delete", Path: "a.txt", SHA256: sum},
		"dots":          {Op: "delete", Path: home + string(filepath.Separator) + ".." + string(filepath.Separator) + "a.txt", SHA256: sum},
		"id with path":  {Op: "restore", ID: "../../etc/passwd", SHA256: sum},
		"no id":         {Op: "quarantine", Path: path, SHA256: sum},
		"unknown":       {Op: "run", Path: path, SHA256: sum},
	} {
		if checkRevealFileJob(job) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if err := checkRevealFileJob(proto.RevealFileJob{Op: "delete", Path: path, SHA256: sum}); err != nil {
		t.Error(err)
	}
}

// A search by hash reports files far larger than the 8 MB a search for text
// reads, and they can be acted on too.
func TestRevealFileLarge(t *testing.T) {
	if !canQuarantine(t) {
		t.Skip("needs an administrator")
	}
	kept, home := fileActionDirs(t)
	path := filepath.Join(home, "disk.img")
	content := strings.Repeat("mustra", revealReadCap/4)
	putFile(t, path, content)
	do := func(op, sum string) error {
		_, err := revealFile(kept, proto.RevealFileJob{Op: op, ID: revealTestID, Path: path, SHA256: sum})
		return err
	}
	sum := revealSum([]byte(content))
	// The hash of its beginning is not the hash of the file.
	for _, op := range []string{proto.RevealFileDelete, proto.RevealFileQuarantine} {
		if err := do(op, revealSum([]byte(content[:revealReadCap]))); err != errRevealChanged {
			t.Errorf("%s by the hash of its first 8 MB: %v", op, err)
		}
	}
	wantOnly(t, kept)
	for _, op := range []string{proto.RevealFileQuarantine, proto.RevealFileRestore} {
		if err := do(op, sum); err != nil {
			t.Fatalf("%s: %v", op, err)
		}
	}
	wantOnly(t, kept)
	if got, err := os.ReadFile(path); err != nil || string(got) != content {
		t.Errorf("restored %d bytes, %v; want %d", len(got), err, len(content))
	}
	if err := do(proto.RevealFileDelete, sum); err != nil {
		t.Fatal(err)
	}
	wantOnly(t, home)
}

func TestRevealQuarantineRoom(t *testing.T) {
	if !canQuarantine(t) {
		t.Skip("needs an administrator")
	}
	was := revealDiskFree
	defer func() { revealDiskFree = was }()
	kept, home := fileActionDirs(t)
	path := filepath.Join(home, "a.txt")
	putFile(t, path, "secret")
	job := proto.RevealFileJob{Op: proto.RevealFileQuarantine, ID: revealTestID, Path: path, SHA256: revealSum([]byte("secret"))}
	revealDiskFree = func(string) (uint64, error) { return revealDiskSpare, nil }
	if _, err := revealFile(kept, job); err == nil || !strings.Contains(err.Error(), "not enough room") {
		t.Errorf("onto a full disk: %v", err)
	}
	wantContent(t, path, "secret")
	wantOnly(t, kept)

	// What an agent that was stopped left half-copied goes with the next one.
	putFile(t, filepath.Join(kept, ".rq-9876543210.123"), "half")
	revealDiskFree = func(string) (uint64, error) { return 0, os.ErrInvalid }
	if _, err := revealFile(kept, job); err != nil {
		t.Fatalf("with an unknown amount of room: %v", err)
	}
	wantOnly(t, kept, revealTestID, revealTestID+".meta")
}

// A quarantined copy that was tampered with is neither restored nor deleted.
func TestRevealKeptTampered(t *testing.T) {
	if !canQuarantine(t) {
		t.Skip("needs an administrator")
	}
	kept, home := fileActionDirs(t)
	path := filepath.Join(home, "a.txt")
	putFile(t, path, "secret")
	job := proto.RevealFileJob{Op: proto.RevealFileQuarantine, ID: revealTestID, Path: path, SHA256: revealSum([]byte("secret"))}
	if _, err := revealFile(kept, job); err != nil {
		t.Fatal(err)
	}
	putFile(t, filepath.Join(kept, revealTestID), "other")
	for _, op := range []string{proto.RevealFileRestore, proto.RevealFileDiscard} {
		job.Op = op
		if _, err := revealFile(kept, job); err != errRevealKeptOther {
			t.Errorf("%s: %v", op, err)
		}
	}
	wantOnly(t, home)
	wantOnly(t, kept, revealTestID, revealTestID+".meta")
}
