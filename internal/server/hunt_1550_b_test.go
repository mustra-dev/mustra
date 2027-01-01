package server

import (
	"os/exec"
	"strings"
	"testing"
)

// Alpine has no sudo unless somebody adds it, so a command that starts with
// it does not work there.
func TestInstallShUninstallHintWithoutSudo(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	script := renderInstallSh(t)
	start := strings.Index(script, "if command -v sudo")
	end := strings.Index(script, "# Full Disk Access, which root")
	if start < 0 || end < start {
		t.Fatal("the script does not ask for sudo before it names it")
	}
	for name, c := range map[string]struct {
		fakes map[string]string
		want  string
	}{
		"with sudo":    {map[string]string{"sudo": "#!/bin/sh\n"}, "this machine: sudo /opt/x/uninstall.sh"},
		"without sudo": {nil, "this machine, as root: /opt/x/uninstall.sh"},
	} {
		cmd := exec.Command(sh, "-c", "INSTALL_DIR=/opt/x\n"+script[start:end])
		cmd.Env = []string{"PATH=" + writeFakes(t, c.fakes)}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), c.want) {
			t.Errorf("%s: %q, %v", name, out, err)
		}
	}
}
