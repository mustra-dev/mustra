package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// A file goes and comes back with its own access list, open or closed to what
// its folder gives, and with the mark of a download.
func TestRestoredFileHasItsAccessList(t *testing.T) {
	_, home := fileActionDirs(t)
	path := filepath.Join(home, "a.txt")
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	me := user.User.Sid.String()
	for name, list := range map[string]string{
		"with the folder's": "D:(A;;FA;;;" + me + ")(A;;FR;;;S-1-5-21-1-2-3-1001)",
		"closed":            "D:P(A;;FA;;;" + me + ")(A;;FR;;;S-1-5-21-1-2-3-1001)",
	} {
		t.Run(name, func(t *testing.T) {
			putFile(t, path, "secret")
			defer os.Remove(path)
			sd, err := windows.SecurityDescriptorFromString(list)
			if err != nil {
				t.Fatal(err)
			}
			dacl, _, err := sd.DACL()
			if err != nil {
				t.Fatal(err)
			}
			how := windows.SECURITY_INFORMATION(windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
			if strings.HasPrefix(list, "D:P") {
				how = windows.PROTECTED_DACL_SECURITY_INFORMATION
			}
			if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|how, nil, nil, dacl, nil); err != nil {
				t.Fatal(err)
			}
			const mark = "[ZoneTransfer]\r\nZoneId=3\r\n"
			if err := os.WriteFile(path+":"+markStream, []byte(mark), 0o600); err != nil {
				t.Fatal(err)
			}
			describe := func() string {
				sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
					windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
				if err != nil {
					t.Fatal(err)
				}
				return sd.String()
			}
			before := describe()

			f, err := openFinding(path)
			if err != nil {
				t.Fatal(err)
			}
			meta := f.Meta()
			meta.Path = path
			err = f.Remove(revealSum([]byte("secret")))
			f.Close()
			if err != nil {
				t.Fatal(err)
			}
			if whole, err := placeRevealFile(meta, strings.NewReader("secret")); err != nil || !whole {
				t.Fatalf("whole=%v err=%v, kept %+v", whole, err, meta)
			}
			wantContent(t, path, "secret")
			wantContent(t, path+":"+markStream, mark)
			if after := describe(); after != before {
				t.Errorf("access list:\n now %s\n was %s", after, before)
			}
		})
	}
}
