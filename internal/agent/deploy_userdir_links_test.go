//go:build unix

package agent

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// What a user puts into the workspace of a deployment that runs as them must
// not become a way to own root's files.
func TestHandDirToUserRefusesAnotherNameOfAFile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("changing ownership needs root")
	}
	base := t.TempDir()
	dir, outside := filepath.Join(base, "work"), filepath.Join(base, "protected")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outside, []byte("root only"), 0o600); err != nil {
		t.Fatal(err)
	}
	planted := filepath.Join(dir, "planted")
	if err := os.Link(outside, planted); err != nil {
		t.Skip(err)
	}
	if err := handDirToUser(dir, "nobody", 65534, 65534); err == nil {
		t.Error("a second name of a file was accepted")
	}
	var st syscall.Stat_t
	if err := syscall.Stat(outside, &st); err != nil {
		t.Fatal(err)
	}
	if st.Uid != 0 {
		t.Errorf("the file outside now belongs to %d", st.Uid)
	}
	// The user's own second names, and files they made unreadable, are fine.
	if err := os.Remove(planted); err != nil {
		t.Fatal(err)
	}
	own := filepath.Join(dir, "own")
	if err := os.WriteFile(own, nil, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(own, 65534, 65534); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(own, own+"2"); err != nil {
		t.Fatal(err)
	}
	if err := handDirToUser(dir, "nobody", 65534, 65534); err != nil {
		t.Errorf("the user's own files: %v", err)
	}
}
