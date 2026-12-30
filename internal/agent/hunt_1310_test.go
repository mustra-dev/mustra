package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

const testInfoPlist = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleExecutable</key><string>Example</string><key>CFBundleShortVersionString</key><string>7.1</string></dict></plist>`

func writeTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func testSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skip("no symlinks here: ", err)
	}
}

// An iPhone app on a Mac has its Info.plist in the app it wraps.
func TestWrappedAppVersion(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "Example.app")
	writeTestFile(t, filepath.Join(app, "Wrapper", "Inner.app", "Info.plist"), testInfoPlist)
	testSymlink(t, filepath.Join("Wrapper", "Inner.app"), filepath.Join(app, "WrappedBundle"))
	if v, e := appBundleInfo(app); v != "7.1" || e != "example" {
		t.Errorf("wrapped app: %q %q", v, e)
	}

	// A link out of the bundle is not followed, relative or absolute.
	outside := filepath.Join(dir, "outside")
	writeTestFile(t, filepath.Join(outside, "Info.plist"), testInfoPlist)
	for i, target := range []string{outside, filepath.Join("..", "outside")} {
		bad := filepath.Join(dir, fmt.Sprintf("Bad%d.app", i))
		testSymlink(t, target, filepath.Join(bad, "WrappedBundle"))
		if v, e := appBundleInfo(bad); v != "" || e != "" {
			t.Errorf("link to %s: read %q %q from outside the bundle", target, v, e)
		}
	}
	bad := filepath.Join(dir, "BadFile.app")
	writeTestFile(t, filepath.Join(bad, "Wrapper", "Inner.app", "x"), "")
	testSymlink(t, filepath.Join("Wrapper", "Inner.app"), filepath.Join(bad, "WrappedBundle"))
	testSymlink(t, filepath.Join(outside, "Info.plist"), filepath.Join(bad, "Wrapper", "Inner.app", "Info.plist"))
	if v, _ := appBundleInfo(bad); v != "" {
		t.Errorf("a linked Info.plist outside the bundle was read: %q", v)
	}
}

func TestAppBundlesInSubfolders(t *testing.T) {
	root, system := t.TempDir(), t.TempDir()
	for _, dir := range []string{
		"Top.app/Contents/Helpers/Helper.app", "Utilities/Terminal.app", "Vendor/Suite 2026/Edit.app",
		"a/b/c/Deepest.app", "a/b/c/d/TooDeep.app", "Empty",
	} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeTestFile(t, filepath.Join(root, "NotABundle.app"), "")
	writeTestFile(t, filepath.Join(system, "Safari.app", "Contents", "Info.plist"), testInfoPlist)
	if err := os.MkdirAll(filepath.Join(system, "Elsewhere.app"), 0o755); err != nil {
		t.Fatal(err)
	}
	testSymlink(t, filepath.Join(system, "Safari.app"), filepath.Join(root, "Safari.app"))
	testSymlink(t, system, filepath.Join(root, "Linked folder"))
	testSymlink(t, root, filepath.Join(root, "Vendor", "Loop"))
	testSymlink(t, filepath.Join(root, "Top.app"), filepath.Join(root, "Vendor", "Again.app"))
	testSymlink(t, filepath.Join(root, "gone"), filepath.Join(root, "Broken.app"))

	var got []string
	for _, b := range appBundles(context.Background(), root) {
		rel, err := filepath.Rel(root, b)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, filepath.ToSlash(rel))
	}
	want := []string{"Safari.app", "Top.app", "Utilities/Terminal.app", "Vendor/Suite 2026/Edit.app", "a/b/c/Deepest.app"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if v, _ := appBundleInfo(filepath.Join(root, "Safari.app")); v != "7.1" {
		t.Errorf("a linked app's version: %q", v)
	}
	if got := appBundles(context.Background(), filepath.Join(root, "missing")); len(got) != 0 {
		t.Errorf("no folder: %q", got)
	}
}

func TestAppBundlesReadsABoundedNumberOfFolders(t *testing.T) {
	root := t.TempDir()
	for i := range maxAppFolders + 50 {
		if err := os.MkdirAll(filepath.Join(root, fmt.Sprintf("%04d", i), "App.app"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if got := len(appBundles(context.Background(), root)); got != maxAppFolders-1 { // the root is one
		t.Errorf("%d apps, want %d", got, maxAppFolders-1)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got := appBundles(ctx, root); len(got) != 0 {
		t.Errorf("cancelled: %d apps", len(got))
	}
}

func TestParseLaunchdServices(t *testing.T) {
	got := parseLaunchdServices("PID\tStatus\tLabel\n-\t0\tcom.example.idle\n412\t0\tExample Helper Tool\n-\t-9\tcom.example.killed\n\nbroken line\n")
	want := []proto.ServiceInfo{{Name: "com.example.idle", Status: "stopped"}, {Name: "Example Helper Tool", Status: "running"}, {Name: "com.example.killed", Status: "stopped"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got := parseLaunchdServices(""); len(got) != 0 {
		t.Errorf("no output: %+v", got)
	}
}

// Without quser the sessions come from Windows itself, with the same values.
func TestWindowsSessionReadsLikeQuser(t *testing.T) {
	const logon = 134366941200000000 // 2026-10-17T07:02:00Z
	for _, c := range []struct {
		user, station string
		id, state     uint32
		logon         int64
		want          proto.LoggedInUser
		ok            bool
	}{
		{"Anna", "Console", 1, 0, logon, proto.LoggedInUser{User: "anna", Terminal: "console", SessionID: 1, State: "Active", Started: "2026-10-17T07:02:00Z"}, true},
		{"bernd meier", "RDP-Tcp#3", 12, 0, 0, proto.LoggedInUser{User: "bernd meier", Terminal: "rdp-tcp#3", SessionID: 12, State: "Active"}, true},
		{"carol", "", 3, wtsDisconnected, logon, proto.LoggedInUser{User: "carol", Terminal: "disconnected", SessionID: 3, State: "Disc", Started: "2026-10-17T07:02:00Z"}, true},
		{"", "Services", 0, wtsDisconnected, 0, proto.LoggedInUser{}, false},
		{"", "Console", 2, 1, 0, proto.LoggedInUser{}, false},
	} {
		if got, ok := windowsSession(c.user, c.station, c.id, c.state, c.logon); ok != c.ok || got != c.want {
			t.Errorf("%q on %q: %+v %v, want %+v %v", c.user, c.station, got, ok, c.want, c.ok)
		}
	}
}
