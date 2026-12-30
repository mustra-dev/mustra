package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

// /dev/shm is where malware on Linux likes to live. It is left out of a scan
// of everything, but a scan that names it has to look into its folders.
func TestScanYaraLooksIntoANamedMemoryFolder(t *testing.T) {
	root, err := os.MkdirTemp("/dev/shm", "mustra-test-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(root)
	hidden := filepath.Join(root, ".x", "y", "dropper")
	if err := os.MkdirAll(filepath.Dir(hidden), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hidden, []byte(yaraTestEICAR), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]int{
		root: 1, root + "/*": 1, root + "/**/dropper": 1, "/dev/shm/mustra-test-*": 1,
	} {
		job := proto.YaraScanJob{ScanID: "s1", Rules: []proto.YaraRuleSpec{{ID: "r1", Name: "EICAR", Source: yaraTestRule}}, Paths: []string{path}}
		rules, err := compileYaraJob(job)
		if err != nil {
			t.Fatal(err)
		}
		report := proto.YaraScanReport{}
		scanYara(t.Context(), job, rules, &report)
		if len(report.Matches) != want {
			t.Errorf("%s: %d matches, want %d", path, len(report.Matches), want)
		}
	}
}

func TestYaraSkipsVirtualFoldersNobodyNamed(t *testing.T) {
	for path, want := range map[string][]string{
		"/":           {"/proc", "/sys", "/dev", "/run"},
		"/home":       {"/proc", "/sys", "/dev", "/run"},
		"/dev/shm":    {"/proc", "/sys", "/run"},
		"/run/**/*":   {"/proc", "/sys", "/dev"},
		"/runner":     {"/proc", "/sys", "/dev", "/run"},
		"/proc/1/cwd": {"/proc", "/sys", "/dev", "/run"}, // endless and kernel state, whoever asks
	} {
		got := yaraSkipsFor(path)
		if len(got) != len(want) {
			t.Errorf("%s: %v, want %v", path, got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s: %v, want %v", path, got, want)
			}
		}
	}
}
