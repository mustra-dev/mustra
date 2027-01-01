//go:build windows

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A key closed to everybody but its owner must not open up when it is renewed,
// nor must the copy of the old one.
func TestReplacedFileKeepsItsAccessList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.key")
	if err := os.WriteFile(path, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok := windows.GetCurrentProcessToken()
	user, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := user.User.Sid.String()
	if out, err := exec.Command("icacls", path, "/inheritance:r", "/grant:r", "*"+me+":F").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	list := func(p string) string {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		return sd.String()
	}
	want := list(path)
	if !strings.Contains(want, "D:P") {
		t.Fatalf("the test file still inherits: %s", want)
	}
	r, err := replaceFile(path, func([]byte) ([]byte, error) { return []byte("new"), nil }, 0o600, backupStamp())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{path, r.backup} {
		if got := list(p); strings.ReplaceAll(got, "AI", "") != strings.ReplaceAll(want, "AI", "") {
			t.Errorf("%s has %s, want %s", filepath.Base(p), got, want)
		}
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != "new" {
		t.Errorf("holds %q, %v", got, err)
	}
}
