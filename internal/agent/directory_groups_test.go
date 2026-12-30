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
		"an id without -z": {`[ "$1" = -Gn ] || { echo "illegal option" >&2; exit 1; }
echo "wheel staff"`, []string{"staff", "wheel"}},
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
