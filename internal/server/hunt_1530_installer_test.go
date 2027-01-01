package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// shFunction cuts one top-level function out of a shell script, so a test can
// run it with the commands around it replaced.
func shFunction(t *testing.T, script, name string) string {
	t.Helper()
	start := strings.Index(script, "\n"+name+"() {\n")
	if start < 0 {
		t.Fatalf("the script has no function %s", name)
	}
	end := strings.Index(script[start:], "\n}\n")
	if end < 0 {
		t.Fatalf("function %s has no end", name)
	}
	return script[start : start+end+3]
}

// writeFakes puts stand-ins for commands in a directory of their own.
func writeFakes(t *testing.T, fakes map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// curl learned --retry-all-errors in 7.71. Rocky and RHEL 8 (7.61) and Ubuntu
// 20.04 (7.68) refuse the whole command over it, so every download failed
// there, the HTTP/1.1 attempt included.
func TestInstallShDownloadsWithAnOlderCurl(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	const curl = `#!/bin/sh
out=; all=
while [ $# -gt 0 ]; do
  case "$1" in
    --retry-all-errors) [ "$OLD" = 1 ] && { echo "curl: option $1: is unknown" >&2; exit 2; }; all=" all" ;;
    --version) exit 0 ;;
    -o) out=$2; shift ;;
  esac
  shift
done
echo "fetched$all" > "$out"
`
	dir := writeFakes(t, map[string]string{"curl": curl})
	for old, want := range map[string]string{"1": "fetched", "0": "fetched all"} {
		out := filepath.Join(t.TempDir(), "out")
		cmd := exec.Command(bash, "-c", "set -euo pipefail\n"+shFunction(t, renderInstallSh(t), "fetch")+`fetch https://example.test/x "$1"`, "sh", out)
		cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "OLD="+old)
		msg, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("OLD=%s: the download failed: %v\n%s", old, err, msg)
			continue
		}
		got, _ := os.ReadFile(out)
		if strings.TrimSpace(string(got)) != want {
			t.Errorf("OLD=%s: got %q, want %q", old, got, want)
		}
	}
}
