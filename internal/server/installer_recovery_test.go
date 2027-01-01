package server

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The agent's recovery job needs cron where there is no systemd. Without one
// running, nobody was told: only the agent's own log said there is no job.
func TestInstallerSaysWhenNothingRunsTheRecoveryJob(t *testing.T) {
	script := renderInstallSh(t)
	start := strings.Index(script, "  # The agent registers its recovery job")
	if start < 0 {
		t.Fatal("the OpenRC branch does not look for cron")
	}
	part := script[start:]
	part = part[:strings.Index(part, "\nelif [ \"$goos\" = \"linux\" ]")]
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	const stock = "*/15 * * * * run-parts /etc/periodic/15min\n"
	for name, c := range map[string]struct {
		running, busybox bool
		crontab, want    string
	}{
		"no cron running":            {false, true, stock, "No cron daemon is running"},
		"alpine as it ships":         {true, true, stock, ""},
		"alpine, line commented out": {true, true, "#" + stock, "does not run /etc/periodic/15min"},
		"another cron":               {true, false, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			write := func(name, body string) {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			write("root", c.crontab)
			pgrep := "#!/bin/sh\nexit 1\n"
			if c.running {
				pgrep = "#!/bin/sh\n[ \"$1\" = crond ]\n"
			}
			write("pgrep", pgrep)
			target := "cronie"
			if c.busybox {
				target = "busybox"
			}
			write(target, "#!/bin/sh\n")
			if err := os.Symlink(target, filepath.Join(dir, "crond")); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(sh, "-euc", strings.ReplaceAll(part, "/etc/crontabs/root", filepath.Join(dir, "root")))
			cmd.Env = []string{"PATH=" + dir + ":" + os.Getenv("PATH")}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if (c.want == "") != (len(out) == 0) || !strings.Contains(string(out), c.want) {
				t.Errorf("got %q, want %q", out, c.want)
			}
		})
	}
	if !strings.Contains(script[strings.Index(script, "<<'UNINSTALL_EOF'"):], "/etc/periodic/15min/mustra-agent-recover") {
		t.Error("the uninstaller leaves the recovery job behind")
	}
}
