package server

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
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

// Running an install command is one way to update an agent. It wrote the
// service definition anew and dropped the flags somebody had set there, so a
// host that was not to ask registries about its containers did so again.
func TestInstallShKeepsFlagsSetOnTheHost(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	script := renderInstallSh(t)
	for name, c := range map[string]struct{ path, body, want string }{
		"systemd": {"/etc/systemd/system/mustra-agent.service",
			"# --log-level debug\nExecStart=/opt/mustra-agent/mustra-agent --nats-url tls://x:4222 --site a --data-dir /d --nats-ca /c \\\n --no-container-update-checks --sbom-exclude /srv/*,/x --log-level=warn\n",
			"--no-container-update-checks --sbom-exclude=/srv/*,/x --log-level=warn"},
		"openrc": {"/etc/init.d/mustra-agent", `command_args="--nats-url tls://x:4222 --site a --data-dir /d -sbom-interval 0"` + "\n", "--sbom-interval=0"},
		"launchd": {"/Library/LaunchDaemons/com.mustra.agent.plist",
			"<string>--site</string><string>a</string>\n<string>--self-service-addr</string><string></string>\n<string>--no-container-image-scan</string>\n",
			"--self-service-addr= --no-container-image-scan"},
		"hostile": {"/usr/local/etc/rc.d/mustra_agent", "--log-level $(id) --sbom-roots=`id` --nats-password x --enroll-token y\n", ""},
		"plain":   {"/etc/init.d/mustra-agent", `command_args="--nats-url tls://x:4222 --site a --data-dir /d "` + "\n", ""},
	} {
		root := t.TempDir()
		fn := shFunction(t, script, "installed_flags")
		for _, p := range []string{"/etc/systemd/system/mustra-agent.service", "/etc/init.d/mustra-agent", "/usr/local/etc/rc.d/mustra_agent", "/Library/LaunchDaemons/com.mustra.agent.plist"} {
			fn = strings.ReplaceAll(fn, p, filepath.Join(root, p))
		}
		f := filepath.Join(root, c.path)
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(c.body), 0o644); err != nil {
			t.Fatal(err)
		}
		// Twice: what an install wrote is what the next one reads.
		for range 2 {
			out, err := exec.Command(bash, "-c", "set -euo pipefail\n"+fn+"\nKEPT=$(installed_flags | tr '\\n' ' '); printf %s \"$KEPT\"").CombinedOutput()
			if got := strings.TrimSpace(string(out)); err != nil || got != c.want {
				t.Errorf("%s: kept %q (%v), want %q", name, got, err, c.want)
			}
			if err := os.WriteFile(f, append([]byte("x --data-dir /d "), out...), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if n := strings.Count(script, "$NATS_CA_ARGS $KEPT_FLAGS"); n != 3 {
		t.Errorf("%d of 3 service definitions carry the flags", n)
	}
	if !strings.Contains(script, `<string>$flag</string>`) {
		t.Error("the plist does not carry the flags")
	}
	ps := renderInstallPs1(t)
	if read, write := strings.Index(ps, "$KeptFlags += "), strings.Index(ps, "$CaArgs + $KeptFlags"); read < 0 || write < read {
		t.Error("install.ps1 does not carry the flags")
	}
}

// runUninstallSh runs uninstall.sh against a directory that stands for the
// machine, and returns its output and what is left of the data directory.
func runUninstallSh(t *testing.T, osName string, files ...string) (out string, left []string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh not available")
	}
	script := renderInstallSh(t)
	start, end := strings.Index(script, "<<'UNINSTALL_EOF'\n"), strings.Index(script, "\nUNINSTALL_EOF\n")
	if start < 0 || end < start {
		t.Fatal("install.sh writes no uninstaller")
	}
	root := t.TempDir()
	part := strings.NewReplacer("=/opt/", "="+root+"/opt/", "=/var/lib/", "="+root+"/var/lib/", " /etc/", " "+root+"/etc/", " /var/log/", " "+root+"/var/log/",
		" /Library/", " "+root+"/Library/", `"/Library/`, `"`+root+"/Library/", `"/Applications/`, `"`+root+"/Applications/",
		" /tmp/", " "+root+"/tmp/", "/usr/bin/stat", "true").Replace(script[start+len("<<'UNINSTALL_EOF'\n") : end])
	for _, f := range append(files, "opt/mustra-agent/mustra-agent") {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	nothing := "#!/bin/sh\nexit 0\n"
	fakes := writeFakes(t, map[string]string{"id": "#!/bin/sh\necho 0\n", "uname": "#!/bin/sh\necho " + osName + "\n",
		"systemctl": nothing, "launchctl": nothing, "rc-service": nothing, "rc-update": nothing, "service": nothing})
	cmd := exec.Command(sh, "-c", part)
	cmd.Env = append(os.Environ(), "PATH="+fakes+":"+os.Getenv("PATH"))
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(root, p)
			left = append(left, rel)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), left
}

// Reveal's quarantine is in the agent's data directory, and holds the only copy
// of what was moved there. Uninstalling deleted people's files with the agent.
func TestUninstallShKeepsFilesInRevealQuarantine(t *testing.T) {
	const vault = "var/lib/mustra-agent/reveal-quarantine/"
	out, left := runUninstallSh(t, "Linux", "var/lib/mustra-agent/mustra-agent.db", "var/lib/mustra-agent/.hidden", vault+"abc", vault+"abc.meta")
	if strings.Join(left, " ") != vault+"abc "+vault+"abc.meta" || !strings.Contains(out, "reveal-quarantine") {
		t.Errorf("left %v\n%s", left, out)
	}
	out, left = runUninstallSh(t, "Linux", "var/lib/mustra-agent/mustra-agent.db")
	if len(left) != 0 || strings.Contains(out, "quarantine") {
		t.Errorf("nothing in quarantine: left %v\n%s", left, out)
	}
	ps := renderInstallPs1(t)
	if keep, remove := strings.Index(ps, `$_.Name -ne "reveal-quarantine"`), strings.Index(ps, `+ $data) {`); keep < 0 || remove < keep {
		t.Error("uninstall.ps1 deletes the files in quarantine")
	}
}

func TestUninstallShRemovesTheLogOnAMac(t *testing.T) {
	if _, left := runUninstallSh(t, "Darwin", "var/log/mustra-agent.log", "Library/LaunchDaemons/com.mustra.agent.plist"); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// An agent that does not stay up ends the install with an error, and there was
// no uninstaller yet to take its service off the machine again.
func TestInstallShWritesTheUninstallerBeforeTheService(t *testing.T) {
	script := renderInstallSh(t)
	uninstaller := strings.Index(script, `chmod 700 "$INSTALL_DIR/uninstall.sh"`)
	for _, service := range []string{"cat > /etc/init.d/mustra-agent", "cat > /etc/systemd/system/mustra-agent.service", "cat > /usr/local/etc/rc.d/mustra_agent", `cat > "$PLIST"`} {
		if i := strings.Index(script, service); i < 0 || uninstaller < 0 || i < uninstaller {
			t.Errorf("%q comes before the uninstaller", service)
		}
	}
	if supervised := strings.Index(script, `if [ "${MUSTRA_NO_SERVICE:-}" = 1 ]; then`); supervised < 0 || supervised > uninstaller {
		t.Error("the Home Assistant add-on would get an uninstaller that does not fit it")
	}
}

// On Home Assistant OS an endpoint whose credential was revoked did not come
// back with a new install command: the add-on left the new token out because it
// had a credential, and the installer said that all was well.
func TestAddonEnrollsAgainWithANewToken(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	for _, tool := range []string{"jq", "sha256sum"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not available")
		}
	}
	raw, err := os.ReadFile("haosaddon/run.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	script := strings.NewReplacer("/data/", root+"/data/", "/opt/mustra-agent", root+"/opt", "/var/lib/mustra-agent", root+"/state",
		"/addon-build-id 2", root+"/build 2", "/tmp/install.sh", root+"/install.sh").Replace(string(raw))
	fakes := writeFakes(t, map[string]string{
		// The server hands out the installer without a token, or with a good one.
		"curl": `#!/bin/sh
for a; do case "$a" in "Authorization: Bearer "*) echo "token ${a##* }" >> "$ROOT/log"; [ "${a##* }" = "$GOOD" ] || { printf 401; exit 22; } ;; esac; [ "$prev" = -o ] && out=$a; prev=$a; done
echo 'echo installed >> "$ROOT/log"' > "$out"; printf 200
`,
		// The add-on is stopped once it has started the agent and would wait.
		"sleep": "#!/bin/sh\nkill -TERM $PPID\n",
	})
	write := func(name, body string) {
		t.Helper()
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("opt/mustra-agent", "#!/bin/sh\necho agent >> \"$ROOT/log\"\n")
	write("opt/service.env", "")
	start := func(build, token, good string) string {
		t.Helper()
		write("build", build)
		write("data/options.json", `{"server_url":"https://c.example.com","enroll_token":"`+token+`"}`)
		_ = os.Remove(filepath.Join(root, "log"))
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bash, "-c", script)
		cmd.Env = append(os.Environ(), "PATH="+fakes+":"+os.Getenv("PATH"), "ROOT="+root, "GOOD="+good)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		log, _ := os.ReadFile(filepath.Join(root, "log"))
		return strings.Join(strings.Fields(string(log)), " ")
	}
	steps := []struct{ what, build, token, good, want string }{
		{"first install", "1", "mte_a", "mte_a", "token mte_a installed agent"},
		{"a restart", "1", "mte_a", "", "agent"},
		{"an update", "2", "mte_a", "", "installed agent"},
		{"a new token", "3", "mte_b", "mte_b", "token mte_b installed agent"},
		{"a token that is no good", "4", "mte_c", "", "token mte_c installed agent"},
		{"and the update after it", "5", "mte_c", "", "installed agent"},
	}
	for i, s := range steps {
		if got := start(s.build, s.token, s.good); got != s.want {
			t.Errorf("%s: %q, want %q", s.what, got, s.want)
		}
		if i == 0 {
			write("state/agent-credential.json", "{}")
		}
	}
	if seen, _ := os.ReadFile(filepath.Join(root, "data/enroll-token-sent")); strings.Contains(string(seen), "mte_") {
		t.Error("the token itself was kept")
	}
}

// A file held open while the old agent was stopped, or a binary that Windows
// would not start, ended the update with no agent running at all.
func TestInstallPs1LeavesAnAgentRunningWhenItFails(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not available")
	}
	script := renderInstallPs1(t)
	start, end := strings.Index(script, "$ExistingService = Get-Service"), strings.Index(script, `Write-Host "mustra-agent installed and started as`)
	if start < 0 || end < start {
		t.Fatal("the part that replaces the agent was not found")
	}
	const fakes = `$ErrorActionPreference = "Stop"
$global:running = $true
function Get-Service { $s = [pscustomobject]@{ Status = $(if ($global:running) { 'Running' } else { 'Stopped' }) }; $s | Add-Member ScriptMethod WaitForStatus { }; $s }
function Stop-Service { $global:running = $false }
function Start-Service {
  [CmdletBinding()] param($Name)
  if ((Get-Content "$InstallDir/mustra-agent.exe") -eq $env:BROKEN) { Write-Error "not a valid Win32 application" } else { $global:running = $true }
}
function sc.exe { }
function Set-ItemProperty { }
function Set-Service { }
function Start-Sleep { }
function Move-Item {
  [CmdletBinding()] param([switch]$Force, $Path, $Destination)
  if ($env:LOCKED -and $Path -like $env:LOCKED) { throw "the file is in use" }
  Microsoft.PowerShell.Management\Move-Item -Force:$Force $Path $Destination
}
`
	for name, c := range map[string]struct {
		env  []string
		fail bool
		exe  string
	}{
		"update":                {nil, false, "new"},
		"python in use":         {[]string{`LOCKED=*agent\python`}, true, "old"},
		"new binary held":       {[]string{"LOCKED=*.new"}, true, "old"},
		"new binary not wanted": {[]string{"BROKEN=new"}, true, "old"},
	} {
		dir := filepath.Join(t.TempDir(), "Program Files", "mustra-agent")
		for f, body := range map[string]string{"mustra-agent.exe": "old", "mustra-agent.exe.new": "new", "ca.crt.new": "ca",
			"python/v": "old", ".python-x/python/v": "new"} {
			p := filepath.Join(dir, f)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		vars := `$InstallDir = "` + dir + `"; $DataDir = "$InstallDir/data"; $PythonStage = "$InstallDir/.python-x"; $AgentStage = "$InstallDir/mustra-agent.exe.new"
$CaStage = "$InstallDir/ca.crt.new"; $HasCa = $true; $EnrollToken = ""; $NatsUrl = "tls://x:4222"; $Site = "a"; $KeptFlags = ""
`
		file := filepath.Join(t.TempDir(), "t.ps1")
		body := fakes + vars + "try {\n" + script[start:end] + "\n} finally { \"running: $global:running\" }\n"
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(pwsh, "-NoProfile", "-File", file)
		cmd.Env = append(os.Environ(), c.env...)
		out, err := cmd.CombinedOutput()
		exe, _ := os.ReadFile(filepath.Join(dir, "mustra-agent.exe"))
		if (err != nil) != c.fail || !strings.Contains(string(out), "running: True") || string(exe) != c.exe {
			t.Errorf("%s: err=%v, binary %q\n%s", name, err, exe, out)
		}
	}
}
