package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// Whoever owns a watched folder can put a link into it. One to a file that
// never ends held up integrity monitoring of the whole endpoint.
func TestIntegrityDoesNotReadTheSystemsOwnFilesystems(t *testing.T) {
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink("/proc/self/status", link); err != nil {
		t.Fatal(err)
	}
	f, ok := describeIntegrityFileOpt(link, true)
	if !ok || f.Hash != "" || f.SymlinkTarget != "/proc/self/status" {
		t.Errorf("%+v, %v: want the link itself, not what it leads to", f, ok)
	}
	target := filepath.Join(t.TempDir(), "conf")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	plain := filepath.Join(t.TempDir(), "plain")
	if err := os.Symlink(target, plain); err != nil {
		t.Fatal(err)
	}
	if f, ok := describeIntegrityFileOpt(plain, true); !ok || f.Hash == "" || f.SymlinkTarget != target {
		t.Errorf("a link to an ordinary file: %+v, %v", f, ok)
	}
}
