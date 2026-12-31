package proto

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

func TestIntegrityCutCovers(t *testing.T) {
	c := &IntegrityCut{Done: []string{"/etc/passwd", "/etc/ssh/", `HKLM\SOFTWARE\Policies`}, Root: "/srv", After: "/srv/b/m"}
	for path, want := range map[string]bool{
		"/etc/passwd": true, "/etc/passwd-": false, "/etc/ssh/sshd_config": true, "/etc/sshd": false,
		"/srv/a": true, "/srv/b/a/z": true, "/srv/b/m": true, "/srv/b/n": false, "/srv/b.txt": false, "/srv/c": false,
		"/other": false, "": false, `HKLM\Software\Policies`: true,
	} {
		if c.Covers(path) != want {
			t.Errorf("%s: %v", path, !want)
		}
	}
	win := &IntegrityCut{Root: `C:\inetpub`, After: `C:\inetpub\b\m`}
	if !win.Covers(`c:\inetpub\b\a`) || win.Covers(`C:\inetpub\c`) || (&IntegrityCut{Root: "/srv"}).Covers("/srv/a") {
		t.Error("Windows paths, or a cut before the first file")
	}
	if !(*IntegrityCut)(nil).Covers("/x") {
		t.Error("a whole list covers everything")
	}
}

// The order has to be the one files are walked in. No two names differ only in
// case, which macOS takes for the same file.
func TestIntegrityCutFollowsTheWalk(t *testing.T) {
	root := t.TempDir()
	for _, p := range []string{"a/x", "a.d/x", "a-b", "a/b/c", "C", "é", "z/z/z", "a b/c", "b"} {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var files []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, _ error) error {
		if !d.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	for i, after := range files {
		c := &IntegrityCut{Root: root, After: after}
		for j, p := range files {
			if c.Covers(p) != (j <= i) {
				t.Errorf("cut after %s: %s covered %v", after, p, j > i)
			}
		}
	}
}

func FuzzIntegrityCutCovers(f *testing.F) {
	f.Add("/etc/a", "/etc", "/etc/b", "/")
	f.Add(`C:\x`, `C:\`, "", `\`)
	f.Fuzz(func(t *testing.T, path, root, after, done string) {
		c := &IntegrityCut{Done: []string{done}, Root: root, After: after}
		if got := c.Covers(path); got != c.Covers(path) {
			t.Fatal("not stable")
		}
	})
}
