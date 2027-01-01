package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

// An update that names no site wrote the default one into the service
// definition, which moved an enrolled endpoint out of its site.
func TestInstallersKeepTheSiteOfAnInstalledAgent(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	render := func(d installScriptData) string {
		var buf bytes.Buffer
		d.DownloadBase, d.NatsURL = "https://console.example.com", "tls://192.0.2.5:4222"
		if err := installShTemplate.Execute(&buf, d); err != nil {
			t.Fatal(err)
		}
		return buf.String()
	}
	definitions := map[string]string{
		"/etc/systemd/system/mustra-agent.service": "ExecStart=/opt/mustra-agent/mustra-agent --nats-url tls://x:4222 --site berlin-2 --data-dir /var/lib/mustra-agent \n",
		"/etc/init.d/mustra-agent":                 `command_args="--nats-url tls://x:4222 --site berlin-2 --data-dir /var/lib/mustra-agent "` + "\n",
		"/usr/local/etc/rc.d/mustra_agent":         `command_args="-f -r /opt/mustra-agent/mustra-agent --nats-url tls://x:4222 --site berlin-2 --data-dir /var/lib/mustra-agent "` + "\n",
		"/Library/LaunchDaemons/com.mustra.agent.plist": "    <string>--nats-url</string><string>tls://x:4222</string>\n" +
			"    <string>--site</string><string>berlin-2</string>\n",
	}
	run := func(script, path, content string) string {
		t.Helper()
		root := t.TempDir()
		start, end := strings.Index(script, "\nSITE="), strings.Index(script, "\npinned_sha()")
		named := strings.Index(script, "\nSITE_NAMED=")
		if start < 0 || named < 0 || end < named {
			t.Fatal("the script's site handling was not found")
		}
		site := script[start+1:]
		site = site[:strings.Index(site, "\n")+1]
		part := site + script[named:end]
		for p := range definitions {
			part = strings.ReplaceAll(part, p, filepath.Join(root, p))
		}
		if path != "" {
			f := filepath.Join(root, path)
			if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		out, err := exec.Command(bash, "-c", "set -euo pipefail\n"+part+"\nprintf %s \"$SITE\"").CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	unnamed := render(installScriptData{Site: defaultSite})
	named := render(installScriptData{Site: "lab", SiteNamed: true})
	for path, content := range definitions {
		if got := run(unnamed, path, content); got != "berlin-2" {
			t.Errorf("%s: an update naming no site installs for %q", path, got)
		}
		if got := run(named, path, content); got != "lab" {
			t.Errorf("%s: an install for site lab uses %q", path, got)
		}
		// What is there is only used when it could have been written by an installer.
		if got := run(unnamed, path, strings.ReplaceAll(content, "berlin-2", "$(id)")); got != defaultSite {
			t.Errorf("%s: a site that is not a plain name became %q", path, got)
		}
	}
	if got := run(unnamed, "", ""); got != defaultSite {
		t.Errorf("a first install naming no site uses %q", got)
	}

	var ps bytes.Buffer
	if err := installPs1Template.Execute(&ps, installScriptData{Site: defaultSite}); err != nil {
		t.Fatal(err)
	}
	keep, write := strings.Index(ps.String(), "if (-not $SiteNamed)"), strings.Index(ps.String(), "$binPath = ")
	if keep < 0 || write < keep {
		t.Error("install.ps1 does not read the installed site before it writes the service")
	}
}

// runAddonInstall runs the installer's Home Assistant branch against a
// stand-in Supervisor, and returns the options it set ("" when it set none).
func runAddonInstall(t *testing.T, d installScriptData, current string) (options, output string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq not available")
	}
	d.DownloadBase, d.NatsURL = "https://console.example.com", "tls://192.0.2.5:4222"
	var buf bytes.Buffer
	if err := installShTemplate.Execute(&buf, d); err != nil {
		t.Fatal(err)
	}
	script, root := buf.String(), t.TempDir()
	bin := writeFakes(t, map[string]string{
		"curl": `#!/bin/sh
url=; data=; out=
while [ $# -gt 0 ]; do
  case "$1" in -d) data=$2; shift ;; -o) out=$2; shift ;; -H|-X|--max-time|--retry) shift ;; http*) url=$1 ;; esac
  shift
done
case "$url" in
  */info) printf '{"data":{"version":"1.2.0","state":"started","update_available":false,"options":%s}}' "$CURRENT" ;;
  */options) printf '%s' "$data" > "$ROOT/options" ;;
  *.tar.gz*) cp "$ROOT/addon.tar.gz" "$out" ;;
esac
`, "sleep": "#!/bin/sh\n"})
	tarball, err := haosAddonTarball()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "addon.tar.gz"), tarball, 0o644); err != nil {
		t.Fatal(err)
	}
	head := script[strings.Index(script, "\nNATS_URL="):strings.Index(script, "\n# The agent needs full administrative rights")]
	site := script[strings.Index(script, "\nSITE_NAMED="):]
	part := "set -euo pipefail\n" + head + site[:strings.Index(site[1:], "\n")+2] + shFunction(t, script, "pinned_sha") +
		shFunction(t, script, "file_sha") + strings.ReplaceAll(shFunction(t, script, "install_haos_addon"), "/addons/mustra_agent", filepath.Join(root, "addon")) +
		"\ninstall_haos_addon tok\n"
	file := filepath.Join(root, "install.sh")
	if err := os.WriteFile(file, []byte(part), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bash, file)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "ROOT="+root, "CURRENT="+current)
	out, _ := cmd.CombinedOutput()
	set, _ := os.ReadFile(filepath.Join(root, "options"))
	return string(set), string(out)
}

// Running the update on Home Assistant again set every option of the add-on
// to what this one script carried: no token, the default site, the default log
// level, and inventory-and-patching mode off.
func TestAddonUpdateKeepsItsOptions(t *testing.T) {
	type opts struct {
		ServerURL     string `json:"server_url"`
		Site          string `json:"site"`
		LogLevel      string `json:"log_level"`
		EnrollToken   string `json:"enroll_token"`
		NoRemoteCode  bool   `json:"no_remote_code"`
		InstallSHA256 string `json:"install_sha256"`
	}
	set := func(d installScriptData, current string) opts {
		t.Helper()
		raw, out := runAddonInstall(t, d, current)
		var body struct {
			Options opts `json:"options"`
		}
		if err := json.Unmarshal([]byte(raw), &body); err != nil {
			t.Fatalf("no options were set (%v): %s", err, out)
		}
		return body.Options
	}
	const plain = `{"server_url":"https://old.example.com","site":"home","log_level":"debug","enroll_token":"mte_old","no_remote_code":false,"install_sha256":""}`
	if got, want := set(installScriptData{Site: defaultSite}, plain), (opts{"https://console.example.com", "home", "debug", "mte_old", false, ""}); got != want {
		t.Errorf("an update without a token set %+v, want %+v", got, want)
	}
	if got := set(installScriptData{Site: "lab", SiteNamed: true, EnrollToken: "mte_new"}, plain); got.Site != "lab" || got.EnrollToken != "mte_new" || got.LogLevel != "debug" {
		t.Errorf("a new install command set %+v", got)
	}
	if got := set(installScriptData{Site: defaultSite, EnrollToken: "mte_new"}, `{}`); got.Site != defaultSite || got.LogLevel != "info" || got.EnrollToken != "mte_new" {
		t.Errorf("a first install set %+v", got)
	}

	const limited = `{"site":"home","log_level":"info","enroll_token":"mte_old","no_remote_code":true,"install_sha256":"abc"}`
	for _, token := range []string{"", "mte_new"} {
		if raw, out := runAddonInstall(t, installScriptData{Site: defaultSite, EnrollToken: token}, limited); raw != "" || !strings.Contains(out, "Nothing was changed") {
			t.Errorf("token %q: an ordinary installer changed an add-on in inventory-and-patching mode: %s\n%s", token, raw, out)
		}
	}
	if got := set(installScriptData{Site: defaultSite, EnrollToken: "mte_new", NoRemoteCode: true}, limited); !got.NoRemoteCode || len(got.InstallSHA256) != 64 || got.Site != "home" {
		t.Errorf("an update in inventory-and-patching mode set %+v", got)
	}
}

// In inventory-and-patching mode the add-on only runs the installer whose hash
// was approved, which is the one the token gets. An enrolled add-on left the
// token out, got another script, and could never be updated.
func TestAddonSendsTheTokenForAnApprovedInstaller(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	raw, err := os.ReadFile("haosaddon/run.sh")
	if err != nil {
		t.Fatal(err)
	}
	script := string(raw)
	start, end := strings.Index(script, "  auth=()\n"), strings.Index(script, "  if [ \"$no_remote_code\" != true ] && [ -f \"$agent.verified\" ]")
	if start < 0 || end < start {
		t.Fatal("the token handling in run.sh was not found")
	}
	for _, tc := range []struct {
		mode     string
		enrolled bool
		sends    bool
	}{{"true", true, true}, {"true", false, true}, {"false", false, true}, {"false", true, false}} {
		cred := filepath.Join(t.TempDir(), "agent-credential.json")
		if tc.enrolled {
			if err := os.WriteFile(cred, []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		part := strings.ReplaceAll(script[start:end], "/var/lib/mustra-agent/agent-credential.json", cred)
		marker := filepath.Join(t.TempDir(), "sent")
		sum := sha256.Sum256([]byte("mte_x"))
		if err := os.WriteFile(marker, []byte(hex.EncodeToString(sum[:])+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(bash, "-c", "token=mte_x token_marker="+marker+" no_remote_code="+tc.mode+"\n"+part+"\necho ${#auth[@]}").CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if sends := strings.TrimSpace(string(out)) == "2"; sends != tc.sends {
			t.Errorf("mode %s, enrolled %v: token sent %v, want %v", tc.mode, tc.enrolled, sends, tc.sends)
		}
	}
}

// Both uninstallers lift a quarantine after they stop the agent, whose
// database is locked until then, and before they delete what knows how.
func TestUninstallersLiftAQuarantineFirst(t *testing.T) {
	var ps bytes.Buffer
	if err := installPs1Template.Execute(&ps, installScriptData{Site: defaultSite}); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct{ script, stop, remove string }{
		"uninstall.sh":  {renderInstallSh(t), "systemctl disable --now mustra-agent 2>", "\nrm -rf \"$INSTALL_DIR\""},
		"uninstall.ps1": {ps.String(), "sc.exe delete mustra-agent", `"C:\Program Files\mustra-agent") + $data) {`},
	} {
		lift := strings.Index(c.script, "--release-quarantine")
		stop, remove := strings.LastIndex(c.script, c.stop), strings.LastIndex(c.script, c.remove)
		if lift < 0 || stop < 0 || remove < 0 || stop > lift || lift > remove {
			t.Errorf("%s: stops at %d, lifts at %d, removes at %d", name, stop, lift, remove)
		}
	}
	if !strings.Contains(ps.String(), "$OutputEncoding = New-Object System.Text.UTF8Encoding $false") {
		t.Error("uninstall.ps1 pipes the password in an encoding that loses letters")
	}
}
