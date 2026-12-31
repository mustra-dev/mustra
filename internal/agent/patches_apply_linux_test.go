package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeAptSystem puts stand-ins for the given commands on the PATH, on a
// system that dpkg installed, and returns the file each apt-get call is
// logged to. The scripts find it as $LOG.
func fakeAptSystem(t *testing.T, scripts map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	for name, body := range scripts {
		script := "#!/bin/sh\necho \"" + name + " $*\" >>\"$LOG\"\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	status := filepath.Join(dir, "status")
	if err := os.WriteFile(status, []byte("Package: demo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := dpkgStatus
	dpkgStatus = status
	t.Cleanup(func() { dpkgStatus = old })
	t.Setenv("LOG", log)
	t.Setenv("PATH", dir)
	return log
}

func aptCalls(t *testing.T, log string) []string {
	t.Helper()
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func applyLinux(t *testing.T, names ...string) (patchApplyResult, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return applyPatchesLinux(ctx, nil, "", names, func(string, string, int) {})
}

// dpkg asks what to do with a configuration file somebody edited, and with
// nobody to answer it leaves the package half installed.
func TestAptKeepsEditedConfigurationFiles(t *testing.T) {
	for _, names := range [][]string{nil, {"demo"}} {
		log := fakeAptSystem(t, map[string]string{"apt-mark": "", "apt-cache": "", "apt-get": `case "$*" in
*install*|*upgrade*) ;; *) exit 0 ;; esac
case "$*" in *-d*) exit 0 ;; esac
case "$*" in *--force-confdef*--force-confold*) ;; *) echo "end of file on stdin at conffile prompt"; exit 100 ;; esac
case "$*" in *install*) ;; *) printf 'The following packages have been kept back:\n  other\n0 upgraded\n' ;; esac`})
		res, err := applyLinux(t, names...)
		if err != nil || len(res.Notes) != 0 {
			t.Errorf("names %v: %v, notes %q\n%s\ncalls: %q", names, err, res.Notes, res.Output, aptCalls(t, log))
		}
	}
}

// Ubuntu gives an update to a growing share of machines. apt lists it on the
// others as well: 22.04 then says "kept back", 24.04 "deferred due to phasing".
func TestUpdatesUbuntuIsStillPhasingInAreLeftAlone(t *testing.T) {
	aptGet := `case "$*" in
*-s*Always-Include-Phased-Updates=true*dist-upgrade*) printf 'Inst demo [1] (2 Ubuntu:24.04 [all])\nInst demo:i386 [1] (2 Ubuntu:24.04 [i386])\nInst plain [1] (2 Ubuntu:24.04 [all])\nConf demo (2)\n' ;;
*-s*dist-upgrade*) printf 'Inst plain [1] (2 Ubuntu:24.04 [all])\n' ;;
*-d*) ;;
*upgrade*) case "$*" in *install*) ;; *) printf 'The following packages have been kept back:\n  demo\n1 upgraded\n' ;; esac ;;
esac`
	scripts := map[string]string{
		"apt-mark":  "",
		"apt-get":   aptGet,
		"apt":       `printf 'Listing...\ndemo/noble-updates 2 all [upgradable from: 1]\nplain/noble-updates 2 all [upgradable from: 1]\n'`,
		"apt-cache": `printf 'demo:\n  Version table:\n     2 500 (phased 10%%)\n'`,
	}
	fakeAptSystem(t, scripts)
	got, err := collectPatchesAPT(context.Background(), nil)
	if err != nil || len(got) != 1 || got[0].Name != "plain" {
		t.Errorf("listed %+v, %v; want only plain", got, err)
	}
	for _, names := range [][]string{nil, {"demo", "plain"}, {"demo"}} {
		log := fakeAptSystem(t, scripts)
		res, err := applyLinux(t, names...)
		if err != nil || len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "demo") {
			t.Errorf("names %v: %v, notes %q", names, err, res.Notes)
		}
		for _, c := range aptCalls(t, log) {
			if strings.Contains(c, " install ") && strings.Contains(c, "demo") {
				t.Errorf("names %v: installed the phased update: %s", names, c)
			}
			if len(names) == 1 && strings.HasSuffix(c, " upgrade") {
				t.Errorf("only the phased update was named, yet everything was upgraded: %s", c)
			}
		}
	}

	// Nothing is being phased in (Debian, or an update out for everyone): no
	// simulation, and an update apt keeps back is still installed by name.
	scripts["apt-cache"] = `printf 'demo:\n  Version table:\n     2 500\n'`
	log := fakeAptSystem(t, scripts)
	if got, err := collectPatchesAPT(context.Background(), nil); err != nil || len(got) != 2 {
		t.Errorf("listed %+v, %v; want both", got, err)
	}
	if _, err := applyLinux(t); err != nil {
		t.Error(err)
	}
	if calls := strings.Join(aptCalls(t, log), "\n"); strings.Contains(calls, " -s ") || !strings.Contains(calls, "install --only-upgrade --no-remove demo") {
		t.Errorf("calls:\n%s", calls)
	}
}

// Fedora and RHEL do not install the needs-restarting program by default; the
// dnf command of the same name mostly is there. Its exit code alone says
// nothing: 1 is also "no such command" and "no repository data".
func TestDNFSaysWhenARestartIsNeeded(t *testing.T) {
	for _, c := range []struct {
		name, dnf, program string
		want               bool
	}{
		{"dnf, needed", `echo "  * kernel-core"; echo "Reboot is required to fully utilize these updates."; exit 1`, "", true},
		{"dnf, not needed", `echo "Reboot should not be necessary."`, "", false},
		{"dnf without the plugin", `echo "No such command: needs-restarting. Please use /usr/bin/dnf --help" >&2; exit 1`, "", false},
		{"dnf without repository data", `echo 'Cache-only enabled but no cache for repository "updates"' >&2; exit 1`, "", false},
		{"the program, needed", `exit 1`, `exit 1`, true},
		{"the program, not needed", `echo "Reboot is required"; exit 1`, `exit 0`, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			scripts := map[string]string{"dnf": `case "$1" in needs-restarting) ;; *) exit 0 ;; esac` + "\n" + c.dnf}
			if c.program != "" {
				scripts["needs-restarting"] = c.program
			}
			fakeAptSystem(t, scripts)
			res, err := applyLinux(t)
			if err != nil || res.RebootRequired != c.want {
				t.Errorf("restart needed %v, %v; want %v", res.RebootRequired, err, c.want)
			}
		})
	}
}

// A maintainer script that starts a daemon without closing its output leaves
// the daemon holding the pipe apt's output is read from.
func TestPatchJobDoesNotWaitForADaemonLeftBehind(t *testing.T) {
	old := softwareWaitDelay
	softwareWaitDelay = 200 * time.Millisecond
	t.Cleanup(func() { softwareWaitDelay = old })
	fakeAptSystem(t, map[string]string{"apt-mark": "", "apt-cache": "",
		"apt-get": `case "$*" in *update*) ;; *-d*) ;; *) echo "Setting up demo (2) ..."; /bin/sleep 20 & ;; esac`})
	start := time.Now()
	res, err := applyLinux(t)
	if err != nil || !strings.Contains(res.Output, "Setting up demo") {
		t.Errorf("%v, output %q", err, res.Output)
	}
	if took := time.Since(start); took > 10*time.Second {
		t.Errorf("the job waited %s for the daemon", took)
	}
}

// dnf 5 (Fedora 41 and later) takes --downloadonly only after the command, and
// refuses it before. dnf 4 and yum take it in either place.
func TestDNFOptionsFollowTheCommand(t *testing.T) {
	for _, names := range [][]string{nil, {"bash"}} {
		log := fakeAptSystem(t, map[string]string{"dnf": `for a; do case "$a" in
upgrade|needs-restarting) exit 0 ;; -y) ;;
*) echo "Unknown argument \"$a\" for command \"dnf5\"." >&2; exit 2 ;; esac; done`})
		if res, err := applyLinux(t, names...); err != nil {
			t.Errorf("names %v: %v\n%s", names, err, res.Output)
		}
		if calls := aptCalls(t, log); len(calls) < 2 || !strings.HasPrefix(calls[0], "dnf -y upgrade --downloadonly") || strings.Contains(calls[1], "--downloadonly") {
			t.Errorf("names %v: calls %q", names, calls)
		}
	}
}

// Proxmox and a minimal Debian have nothing that writes reboot-required.
func TestAptKernelNeedsARestart(t *testing.T) {
	old := rebootRequiredFile
	t.Cleanup(func() { rebootRequiredFile = old })
	rebootRequiredFile = filepath.Join(t.TempDir(), "reboot-required")
	for line, want := range map[string]bool{
		"Setting up linux-image-6.12.57+deb13-cloud-amd64 (6.12.57-1) ...":       true,
		"Setting up linux-image-unsigned-6.8.0-49-generic (6.8.0-49.49) ...":     true,
		"Setting up proxmox-kernel-6.8.12-5-pve-signed (6.8.12-5) ...":           true,
		"Setting up pve-kernel-5.15.158-2-pve (5.15.158-2) ...":                  true,
		"Setting up raspberrypi-kernel (1:1.20230405-1) ...":                     true,
		"Setting up linux-image-amd64 (6.12.57-1) ...":                           false,
		"Setting up linux-headers-6.12.57+deb13-amd64 (6.12.57-1) ...":           false,
		"Setting up curl (8.14.1-2) ...":                                         false,
		"Unpacking linux-image-6.12.57+deb13-amd64 (6.12.57-1) ...":              false,
		"dpkg: error processing linux-image-6.12.57+deb13-amd64 (--configure):":  false,
		"Preparing to unpack .../Setting up linux-image-6.12.57+deb13_amd64.deb": false,
	} {
		fakeAptSystem(t, map[string]string{"apt-mark": "", "apt-cache": "", "apt-get": `case "$*" in
*-s*|*-d*|*update*) ;; *upgrade*) echo "Reading package lists..."; echo "` + line + `" ;; esac`})
		res, err := applyLinux(t)
		if err != nil || res.RebootRequired != want {
			t.Errorf("%s: restart needed %v, %v; want %v", line, res.RebootRequired, err, want)
		}
	}
	os.WriteFile(rebootRequiredFile, nil, 0o600)
	fakeAptSystem(t, map[string]string{"apt-mark": "", "apt-cache": "", "apt-get": ""})
	if res, err := applyLinux(t); err != nil || !res.RebootRequired {
		t.Errorf("a package asked for a restart: %v, %v", res.RebootRequired, err)
	}
}
