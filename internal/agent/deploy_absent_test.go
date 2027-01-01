package agent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Detecting a package by its file's hash or version failed the deployment on
// every endpoint that did not have the file yet: the ones to install it on.
func TestDeployInstallsWhatAHashDetects(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses Unix shell")
	}
	r := deployTestRunner(t)
	marker := filepath.Join(t.TempDir(), "installed")
	const sum = "2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881" // "x"
	hash := &proto.DeployCheck{Kind: "file_hash", Path: marker, Operator: "eq", Value: sum}
	a := proto.DeployAction{Validation: hash, Steps: []proto.DeployStep{{ID: "installer", Script: &proto.DeployScript{Language: "shell", Source: `printf x > "$MUSTRA_PARAM_path"`}}}}
	r.st.Job.Packages = []proto.DeployPackagePlan{{PackageID: "app", Operation: "install", Parameters: map[string]string{"path": marker},
		Variant: proto.DeployVariant{OS: runtime.GOOS, Detection: hash, Actions: map[string]proto.DeployAction{"install": a}}}}
	if e := r.run(context.Background()); e != nil {
		t.Fatal(e)
	}
}

func TestDeployChecksOfWhatIsNotThere(t *testing.T) {
	r := deployTestRunner(t)
	gone := filepath.Join(t.TempDir(), "gone")
	checks := []proto.DeployCheck{{Kind: "file_hash", Path: gone, Operator: "eq", Value: "00"}, {Kind: "file_hash", Path: gone, Operator: "ne", Value: "00"}}
	if runtime.GOOS != "linux" { // no version metadata to read there
		checks = append(checks, proto.DeployCheck{Kind: "file_version", Path: gone, Operator: "version", Value: ">=1"})
	}
	if runtime.GOOS == "windows" {
		checks = append(checks,
			proto.DeployCheck{Kind: "registry", Path: `HKLM\SOFTWARE\mustra-no-such-key`, Name: "v", Operator: "eq", Value: "1"},
			proto.DeployCheck{Kind: "registry", Path: `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`, Name: "mustra-no-such-value", Operator: "eq", Value: "1"})
	}
	for _, c := range checks {
		if ok, e := r.check(context.Background(), proto.DeployPackagePlan{}, &c); ok || e != nil {
			t.Errorf("%s %s: %t, %v; want not satisfied", c.Kind, c.Operator, ok, e)
		}
	}
	// There, but not readable as a file: still an error, not an absence.
	dir := proto.DeployCheck{Kind: "file_hash", Path: t.TempDir(), Operator: "eq", Value: "00"}
	if _, e := r.check(context.Background(), proto.DeployPackagePlan{}, &dir); e == nil {
		t.Error("hashing a directory was no error")
	}
}

// PowerShell's Get-FileHash and many download pages print the hash in capitals.
func TestDeployHashCheckIgnoresCase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "setup.bin")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &deployRunner{}
	for _, want := range []string{"2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881", " 2D711642B726B04401627CA9FBAC32F5C8530FB1903CC4DB02258717921A4881\n"} {
		for op, holds := range map[string]bool{"": true, "eq": true, "ne": false} {
			got, err := r.check(t.Context(), proto.DeployPackagePlan{}, &proto.DeployCheck{Kind: "file_hash", Path: path, Operator: op, Value: want})
			if err != nil || got != holds {
				t.Errorf("%q %q: %t, %v", op, want, got, err)
			}
		}
	}
}
