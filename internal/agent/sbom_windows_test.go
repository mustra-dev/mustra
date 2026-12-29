package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsManagedBy(t *testing.T) {
	system := filepath.Join(os.Getenv("SystemRoot"), "System32", "kernel32.dll")
	if sbomManagedBy(system) != "os" || sbomManagedBy(system+"!/lib/x.jar") != "os" {
		t.Error("a file of Windows' own is not recognised")
	}
	mine := filepath.Join(t.TempDir(), "x.jar")
	if err := os.WriteFile(mine, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{mine, mine + "!/lib/y.jar", filepath.Join(t.TempDir(), "missing")} {
		if sbomManagedBy(p) != "" {
			t.Errorf("%s reads as Windows' own", p)
		}
	}
}
