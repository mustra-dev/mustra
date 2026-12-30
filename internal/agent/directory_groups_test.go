package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

// Groups of Active Directory have spaces in their names.
func TestGroupNamesKeepTheirSpaces(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a shell script for id")
	}
	for name, c := range map[string]struct {
		script string
		want   []string
	}{
		"GNU id": {`[ "$1" = -Gnz ] && printf 'domain users\000wheel\000' || echo 'domain users wheel'`, []string{"domain users", "wheel"}},
		// What macOS prints for an account of Active Directory.
		"an id without -z": {`case "$1" in -Gn) echo 'staff CORP\domain users everyone'; exit;; -*) echo "id: illegal option -- z" >&2; exit 1;; esac
echo 'uid=1711(ana) gid=20(staff) groups=20(staff),513(CORP\domain users),12(everyone),701(com.apple.sharepoint.group.1)'`,
			[]string{`CORP\domain users`, "com.apple.sharepoint.group.1", "everyone", "staff"}},
		"no such user": {`exit 1`, nil},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "id"), []byte("#!/bin/sh\n"+c.script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		t.Setenv("PATH", dir+":/usr/bin:/bin")
		if got := groupsOf(t.Context(), "alice"); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestParseIDGroups(t *testing.T) {
	for in, want := range map[string][]string{
		"uid=0(root) gid=0(wheel) groups=0(wheel),1(daemon)\n":              {"wheel", "daemon"},
		"uid=5(a) gid=5(a) groups=5(a),1234,6(b)\n":                         {"a", "1234", "b"},
		"uid=5(a) gid=5(a) groups=5(a),1234":                                {"a", "1234"},
		"uid=5(a) gid=5(a) groups=7(Sales, EMEA (north)),8(R&D),9(x),y),10": {"Sales, EMEA (north)", "R&D", "x),y", "10"},
		"uid=5(a) gid=5(a)":         nil,
		"uid=5(a) gid=5(a) groups=": nil,
		"id: nobody: no such user":  nil,
	} {
		if got := parseIDGroups(in); !slices.Equal(got, want) {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

func FuzzParseIDGroups(f *testing.F) {
	f.Add("uid=501(ana) gid=20(staff) groups=20(staff),513(CORP\\domain users),12(everyone)")
	f.Add(" groups=1(,2(,3),4")
	f.Fuzz(func(t *testing.T, out string) {
		for _, g := range parseIDGroups(out) {
			if g == "" {
				t.Fatalf("%q: a group without a name", out)
			}
		}
	})
}
