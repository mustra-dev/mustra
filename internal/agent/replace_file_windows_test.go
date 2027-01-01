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

// A new key or secret is for SYSTEM and administrators only, whatever its
// folder gives to others, as it is root's alone elsewhere. A certificate is
// for whoever may read the folder.
func TestANewKeyIsClosedToOthers(t *testing.T) {
	dir := t.TempDir()
	if out, err := exec.Command("icacls", dir, "/grant", "*S-1-5-32-545:(OI)(CI)R").CombinedOutput(); err != nil {
		t.Fatalf("icacls: %v %s", err, out)
	}
	// Not IsElevated: a service account such as CI's is, and has no such right.
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := windows.Token(0).IsMember(admins)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		mode   os.FileMode
		closed bool
	}{"new.key": {0o600, true}, "new.crt": {0o644, false}} {
		path := filepath.Join(dir, name)
		if admin {
			if _, err := replaceFile(path, func([]byte) ([]byte, error) { return []byte("new"), nil }, c.mode, backupStamp()); err != nil {
				t.Fatal(err)
			}
		} else { // who is no administrator cannot rename a file closed to them
			f, err := os.Create(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := fillFile(f, []byte("new"), c.mode, nil); err != nil {
				t.Fatal(err)
			}
		}
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		if got := sd.String(); strings.Contains(got, ";;;BU)") == c.closed || strings.Contains(got, "D:P") != c.closed {
			t.Errorf("%s has %s", name, got)
		}
	}
}
