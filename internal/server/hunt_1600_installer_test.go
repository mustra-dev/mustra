package server

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func renderInstallPs1(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	if err := installPs1Template.Execute(&buf, installScriptData{DownloadBase: "https://console.example.com",
		NatsURL: "tls://192.0.2.5:4222", HasCA: true, Site: defaultSite, AgentVersion: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

// Apps & features starts the uninstaller without administrator rights, and it
// starts itself again with them. Start-Process does not quote its arguments, so
// PowerShell was asked to run "C:\Program" and the window closed: the agent
// could not be removed that way at all.
func TestUninstallPs1QuotesItsPathWhenItElevates(t *testing.T) {
	for _, line := range strings.Split(renderInstallPs1(t), "\n") {
		if strings.Contains(line, "-Verb RunAs") {
			if !strings.Contains(line, `"-File", ('"' + $PSCommandPath + '"')`) {
				t.Errorf("the path is not quoted: %s", line)
			}
			return
		}
	}
	t.Error("the uninstaller does not ask for administrator rights")
}

// runUnixCommand runs the console's Linux and macOS command with only the given
// stand-ins and the system's plain tools on the PATH.
func runUnixCommand(t *testing.T, fakes map[string]string, env ...string) (string, error) {
	t.Helper()
	sh, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	dir := writeFakes(t, fakes)
	for _, tool := range []string{"mktemp", "rm", "cut", "env", "sh"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skip(tool + " not available")
		}
		if err := os.Symlink(p, filepath.Join(dir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(sh, "-c", installCommands("https://console.example.com", "mte_x", "", false, "goodsum", "x")["unix"])
	cmd.Env = append([]string{"PATH=" + dir, "TMPDIR=" + t.TempDir()}, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

const (
	fakeCurl = "#!/bin/sh\nexit 0\n"
	fakeSum  = "#!/bin/sh\necho goodsum  f\n"
	fakeBash = "#!/bin/sh\necho \"installing, proxy=$https_proxy/$no_proxy\"\n"
	// Like the real one, it starts the command without the caller's proxy.
	fakeSudo = "#!/bin/sh\nunset https_proxy no_proxy\necho sudo\nexec \"$@\"\n"
)

// Root on Debian or Proxmox VE often has no sudo, and the command stopped at
// "sudo: command not found". Without curl it spoke of an expired token.
func TestUnixInstallCommandOnAMinimalHost(t *testing.T) {
	out, err := runUnixCommand(t, map[string]string{"curl": fakeCurl, "sha256sum": fakeSum, "bash": fakeBash})
	if err != nil || !strings.Contains(out, "installing") {
		t.Errorf("without sudo: %v\n%s", err, out)
	}
	out, err = runUnixCommand(t, map[string]string{"sha256sum": fakeSum, "bash": fakeBash})
	if err == nil || !strings.Contains(out, "curl is not installed") || strings.Contains(out, "token") {
		t.Errorf("without curl: %v\n%s", err, out)
	}
}

// sudo drops the proxy from the environment, so the command fetched the
// installer through it and the installer then could not fetch the agent.
func TestUnixInstallCommandKeepsTheProxy(t *testing.T) {
	all := map[string]string{"curl": fakeCurl, "sha256sum": fakeSum, "bash": fakeBash, "sudo": fakeSudo}
	out, err := runUnixCommand(t, all, "https_proxy=http://proxy.example.com:3128", "no_proxy=a, b")
	if err != nil || !strings.Contains(out, "sudo\n") || !strings.Contains(out, "proxy=http://proxy.example.com:3128/a, b") {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err = runUnixCommand(t, all); err != nil || !strings.Contains(out, "proxy=/\n") {
		t.Errorf("without a proxy: %v\n%s", err, out)
	}
}

// Alpine has no bash, and a push there ended with "bash: not found".
func TestPushRunsWithoutBash(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	for name, fakes := range map[string]map[string]string{
		"sh":   {"sh": "#!" + sh + "\n[ \"$1\" = -s ] && echo ran sh || exec " + sh + " \"$@\"\n"},
		"bash": {"sh": "#!" + sh + "\nexec " + sh + " \"$@\"\n", "bash": "#!" + sh + "\necho ran bash\n"},
	} {
		cmd := exec.Command(sh, "-c", unixPushCommand("root"))
		cmd.Env = []string{"PATH=" + writeFakes(t, fakes)}
		if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "ran "+name {
			t.Errorf("%s: %v %s", name, err, out)
		}
	}
	if c := unixPushCommand("admin"); !strings.HasPrefix(c, "sudo sh -c ") {
		t.Errorf("not as root: %s", c)
	}
}

// wget -q says nothing when it fails, and the installer ended without a reason.
func TestInstallShNamesAFailedDownload(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	cmd := exec.Command(sh, "-c", "set -eu\n"+shFunction(t, renderInstallSh(t), "fetch")+"fetch 'https://c.example.com/downloads/agent?v=1' /dev/null")
	cmd.Env = []string{"PATH=" + writeFakes(t, map[string]string{"wget": "#!/bin/sh\nexit 4\n"})}
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "could not download https://c.example.com/downloads/agent:") {
		t.Errorf("%v: %q", err, out)
	}
}
