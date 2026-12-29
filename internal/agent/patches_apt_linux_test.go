package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAptPresentOnlyWhereItLooksAfterTheSystem(t *testing.T) {
	dir := t.TempDir()
	was := dpkgStatus
	t.Cleanup(func() { dpkgStatus = was })
	dpkgStatus = filepath.Join(dir, "status")
	t.Setenv("PATH", dir)
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("status", "Package: base-files\n")
	if aptPresent() {
		t.Error("found without an apt-get")
	}
	write("apt-get", "#!/bin/sh\n")
	if !aptPresent() {
		t.Error("not found on a Debian system")
	}
	write("status", "")
	if aptPresent() {
		t.Error("found on a system with no .deb package")
	}
	if err := os.Remove(dpkgStatus); err != nil {
		t.Fatal(err)
	}
	if aptPresent() {
		t.Error("found on a system without a dpkg database")
	}
}
