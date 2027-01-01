package mustra

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runInitPreflight runs a copy of deploy/init.sh in a scratch directory,
// with an optional .env, on a PATH holding only what the script needs
// before its docker preflight. docker is deliberately absent, so a script
// that gets that far stops there, at a check that names itself, having
// touched nothing.
func runInitPreflight(t *testing.T, env string) (int, string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	script, err := os.ReadFile("deploy/init.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "init.sh"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	if env != "" {
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(env), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin := t.TempDir()
	for _, tool := range []string{"dirname", "sed", "head"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Skipf("%s not available", tool)
		}
		if err := os.Symlink(p, filepath.Join(bin, tool)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(bin, "openssl"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(bash, filepath.Join(dir, "init.sh"), "--ip", "192.0.2.5")
	cmd.Env = []string{"PATH=" + bin, "HOME=" + dir}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return cmd.ProcessState.ExitCode(), string(out)
}

// A fresh checkout has no .env. Looking up a port it would have recorded
// must fall back to the default, not end the script: under set -e a failed
// lookup in the assignment exited 1 before printing anything, and the quick
// start failed at its first step without a word (#17).
func TestInitScriptRunsWithoutEnvFile(t *testing.T) {
	code, out := runInitPreflight(t, "")
	if code != 1 || !strings.Contains(out, "docker is required") {
		t.Fatalf("want the docker preflight to stop it (exit 1, \"docker is required\"); got exit %d, output %q", code, out)
	}
}

// An existing install's .env still decides the ports: the value is read,
// and a bad one is refused by name.
func TestInitScriptReadsPortsFromEnvFile(t *testing.T) {
	code, out := runInitPreflight(t, "MUSTRA_CONSOLE_PORT=80x0\n")
	if code != 2 || !strings.Contains(out, "port '80x0' is not a number") {
		t.Fatalf("want the .env port rejected (exit 2); got exit %d, output %q", code, out)
	}
}

// initScript runs init.sh to its end against a stand-in docker and
// certificate generator, in a deploy directory holding the given .env, and
// returns its output and the .env it left.
type initScript struct {
	env          string // .env before the run
	dockerMajor  string
	hasNetworks  bool // the stack's networks already exist
	certs        []string
	args         []string
	wantExitCode int
	served       string // the update manifest the running server answers with
	version      string // MUSTRA_VERSION in the environment
}

func (r initScript) run(t *testing.T) (out, env, certArgs string) {
	t.Helper()
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
	}
	script, err := os.ReadFile("deploy/init.sh")
	if err != nil {
		t.Fatal(err)
	}
	write("deploy/init.sh", string(script), 0o755)
	write("deploy/version.env", "MUSTRA_IMAGE_TAG=latest\n", 0o644)
	write("CHANGELOG.md", "# Changelog\n\n## Unreleased\n\nServer 9.9.9 and agents 9.9.9.\n\n## 1.53.0 — 2027-01-01\n\n"+
		"Server 1.53.0 and agents 1.43.0. Update the server first.\n\n## 1.52.0 — 2027-01-01\n\nServer 1.52.0 and agents 1.42.0.\n", 0o644)
	if r.env != "" {
		write("deploy/.env", r.env, 0o600)
	}
	write("deploy/nats/gen-certs.sh", "#!/bin/sh\necho \"$@\" > ../cert-args\n", 0o755)
	example, err := os.ReadFile("deploy/.env.example")
	if err != nil {
		t.Fatal(err)
	}
	write("deploy/.env.example", string(example), 0o644)
	write("deploy/nats/gen-callout-key.sh", "#!/bin/sh\necho seed\necho issuer\n", 0o755)
	for _, c := range r.certs {
		write("deploy/nats/certs/"+c, "x", 0o600)
	}
	networks := ""
	if r.hasNetworks {
		networks = "echo 0123456789ab"
	}
	// The first probe gets 172.18.0.0/16, the second 172.19.0.0/16, ...
	write("bin/docker", `#!/bin/sh
case "$*" in
  "version "*) echo `+r.dockerMajor+`.1.5 ;;
  "compose config") echo "name: deploy" ;;
  "compose exec -T server wget "*"/downloads/mustra-agent-linux-amd64.sig") printf '%s' '`+r.served+`' ;;
  "compose build") echo "building agents [${MUSTRA_AGENT_VERSION-unset}]" ;;
  "network ls "*) `+networks+` ;;
  "network inspect "*) for a; do :; done; echo "172.$((17 + ${a##*-})).0.0/16" ;;
esac
exit 0
`, 0o755)
	// No port is in use, whatever runs on the machine the test is on.
	write("bin/ss", "#!/bin/sh\nexit 0\n", 0o755)
	cmd := exec.Command(bash, append([]string{filepath.Join(dir, "deploy/init.sh")}, r.args...)...)
	cmd.Env = []string{"PATH=" + filepath.Join(dir, "bin") + ":" + os.Getenv("PATH"), "HOME=" + dir}
	if r.version != "" {
		cmd.Env = append(cmd.Env, "MUSTRA_VERSION="+r.version)
	}
	raw, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	if code := cmd.ProcessState.ExitCode(); code != r.wantExitCode {
		t.Fatalf("exit %d, want %d:\n%s", code, r.wantExitCode, raw)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "deploy/.env"))
	args, _ := os.ReadFile(filepath.Join(dir, "cert-args"))
	return string(raw), string(after), strings.TrimSpace(string(args))
}

const existingEnv = "MUSTRA_NATS_CALLOUT_SEED=s\nMUSTRA_NATS_CALLOUT_ISSUER=i\nMUSTRA_NATS_SYS_PASSWORD=p\n" +
	"MUSTRA_AGENT_NATS_URL=tls://192.0.2.7:4222\n"

// Docker before 29 answers "invalid subnet" to the networks compose asks for
// when no subnet is set, so the first start failed after the image build.
func TestInitScriptPinsSubnetsForOlderDocker(t *testing.T) {
	bothCerts := []string{"ca.crt", "server.crt"}
	for name, c := range map[string]struct {
		run            initScript
		network, tools string
	}{
		"docker 26":        {initScript{env: existingEnv, dockerMajor: "26"}, "172.18.0.0/16", "172.19.0.0/16"},
		"docker 29":        {initScript{env: existingEnv, dockerMajor: "29"}, "", ""},
		"networks exist":   {initScript{env: existingEnv, dockerMajor: "26", hasNetworks: true}, "", ""},
		"one set by hand":  {initScript{env: existingEnv + "MUSTRA_TOOLS_SUBNET=172.18.0.0/16\n", dockerMajor: "28"}, "172.19.0.0/16", "172.18.0.0/16"},
		"both set by hand": {initScript{env: existingEnv + "MUSTRA_NETWORK_SUBNET=10.9.1.0/24\nMUSTRA_TOOLS_SUBNET=10.9.2.0/24\n", dockerMajor: "28"}, "10.9.1.0/24", "10.9.2.0/24"},
	} {
		t.Run(name, func(t *testing.T) {
			c.run.args, c.run.certs = []string{"--ip", "192.0.2.7"}, bothCerts
			_, env, _ := c.run.run(t)
			for key, want := range map[string]string{"MUSTRA_NETWORK_SUBNET": c.network, "MUSTRA_TOOLS_SUBNET": c.tools} {
				got := ""
				for _, line := range strings.Split(env, "\n") {
					if v, ok := strings.CutPrefix(line, key+"="); ok {
						got = v
					}
				}
				if got != want {
					t.Errorf("%s=%q, want %q", key, got, want)
				}
			}
		})
	}
}

// Run again on an install whose agents use another address than the one this
// host's default route has, it named the wrong one, and told the operator to
// delete the CA that every installed agent trusts.
func TestInitScriptNamesTheAddressAgentsReallyUse(t *testing.T) {
	out, _, _ := initScript{env: existingEnv, dockerMajor: "29", certs: []string{"ca.crt", "server.crt"},
		args: []string{"--ip", "192.0.2.99"}}.run(t)
	if !strings.Contains(out, "tls://192.0.2.7:4222") || strings.Contains(out, "192.0.2.99") {
		t.Errorf("want the address in .env named, not this host's:\n%s", out)
	}
	if strings.Contains(out, "delete\nnats/certs/") {
		t.Errorf("tells the operator to delete the CA:\n%s", out)
	}
}

// What it says instead has to work: with only the server certificate gone it
// issues another, for the new address and the one agents already use.
func TestInitScriptReissuesAMissingServerCertificate(t *testing.T) {
	_, _, args := initScript{env: existingEnv, dockerMajor: "29", certs: []string{"ca.crt", "ca.key"},
		args: []string{"--ip", "192.0.2.99"}}.run(t)
	if args != "192.0.2.99 192.0.2.7" {
		t.Errorf("gen-certs.sh got %q, want both addresses", args)
	}
}

func TestInitScriptFlagWithoutAValue(t *testing.T) {
	out, _, _ := initScript{env: existingEnv, dockerMajor: "29", args: []string{"--ip"}, wantExitCode: 2}.run(t)
	if !strings.Contains(out, "--ip needs a value") {
		t.Errorf("got %q", out)
	}
}

// --start gave the agents the server's version, so every server-only change
// told every endpoint that it was behind.
func TestInitScriptStartGivesAgentsTheirOwnVersion(t *testing.T) {
	sig := func(v string) string { return "{\n  \"v\": 1,\n  \"version\": \"" + v + "\"\n}\n" }
	for name, c := range map[string]struct {
		run  initScript
		want string // what compose gets; "unset" falls back to the server's
	}{
		"release":              {initScript{env: existingEnv, version: "1.53.0", served: sig("1.42.0")}, "1.43.0"},
		"same version":         {initScript{env: existingEnv, version: "1.53.0", served: sig("1.43.0")}, "1.43.0"},
		"commits since":        {initScript{env: existingEnv, version: "1.53.0-12-gabc1234", served: sig("1.43.0-3-gabc1230")}, "1.43.0-12-gabc1234"},
		"no tags":              {initScript{env: existingEnv, version: "abc1234", served: sig("1.9.0")}, "1.43.0"},
		"not a git checkout":   {initScript{env: existingEnv, served: sig("1.9.0")}, "1.43.0"},
		"fresh install":        {initScript{version: "1.53.0"}, "1.43.0"},
		"pinned in .env":       {initScript{env: existingEnv + "MUSTRA_AGENT_VERSION=1.41.0\n", version: "1.53.0"}, "unset"},
		"had the server's":     {initScript{env: existingEnv, version: "1.53.0", served: sig("1.52.0")}, "unset"},
		"server does not tell": {initScript{env: existingEnv, version: "1.53.0"}, "unset"},
	} {
		t.Run(name, func(t *testing.T) {
			c.run.dockerMajor, c.run.certs = "29", []string{"ca.crt", "server.crt"}
			c.run.args = []string{"--ip", "192.0.2.7", "--start"}
			out, _, _ := c.run.run(t)
			if !strings.Contains(out, "building agents ["+c.want+"]") {
				t.Errorf("want agents [%s]:\n%s", c.want, out)
			}
			if kept := strings.Contains(out, "like the server"); kept != (c.want == "unset" && !strings.Contains(c.run.env, "AGENT_VERSION")) {
				t.Errorf("says it keeps the server's number: %v\n%s", kept, out)
			}
		})
	}
}

// Replacing a CA whose key was moved away would cut off every agent.
func TestGenCertsKeepsACAWithoutItsKey(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	script, err := os.ReadFile("deploy/nats/gen-certs.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o755); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "certs", "ca.crt")
	for p, body := range map[string][]byte{filepath.Join(dir, "gen-certs.sh"): script, ca: []byte("the CA")} {
		if err := os.WriteFile(p, body, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	out, err := exec.Command(bash, filepath.Join(dir, "gen-certs.sh"), "192.0.2.5").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "ca.key") {
		t.Errorf("want a refusal that names ca.key, got %v:\n%s", err, out)
	}
	if got, _ := os.ReadFile(ca); string(got) != "the CA" {
		t.Error("the CA was replaced")
	}
}

// Issuing the broker another certificate named only the new address and the
// one in .env. Every other one it named, such as the address the console gives
// out since it was changed there, was gone, and the agents using it were cut
// off.
func TestGenCertsAddsAnAddressAndKeepsTheOthers(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available")
	}
	script, err := os.ReadFile("deploy/nats/gen-certs.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gen-certs.sh"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	gen := func(ok bool, args ...string) string {
		t.Helper()
		out, err := exec.Command(bash, append([]string{filepath.Join(dir, "gen-certs.sh")}, args...)...).CombinedOutput()
		if (err == nil) != ok {
			t.Fatalf("gen-certs.sh %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	names := func() *x509.Certificate {
		t.Helper()
		pair, err := tls.LoadX509KeyPair(filepath.Join(dir, "certs/server.crt"), filepath.Join(dir, "certs/server.key"))
		if err != nil {
			t.Fatal(err)
		}
		roots := x509.NewCertPool()
		ca, _ := os.ReadFile(filepath.Join(dir, "certs/ca.crt"))
		roots.AppendCertsFromPEM(ca)
		if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots}); err != nil {
			t.Fatal(err)
		}
		return pair.Leaf
	}
	gen(false, "--add", "192.0.2.9") // nothing to add to yet
	gen(true, "192.0.2.5", "mustra.example.com", "2001:db8::5")
	ca, _ := os.ReadFile(filepath.Join(dir, "certs/ca.crt"))
	gen(true, "--add", "192.0.2.9", "agents.example.com")
	leaf := names()
	for _, name := range []string{"nats", "localhost", "127.0.0.1", "192.0.2.5", "mustra.example.com", "2001:db8::5", "192.0.2.9", "agents.example.com"} {
		if err := leaf.VerifyHostname(name); err != nil {
			t.Error(err)
		}
	}
	if out := gen(true, "--add", "192.0.2.9", "2001:DB8::5"); !strings.Contains(out, "already") || !names().Equal(leaf) {
		t.Errorf("a name that is there already changed the certificate:\n%s", out)
	}
	gen(false, "--add")
	if err := os.Remove(filepath.Join(dir, "certs/ca.key")); err != nil {
		t.Fatal(err)
	}
	gen(false, "--add", "192.0.2.10")
	if now, _ := os.ReadFile(filepath.Join(dir, "certs/ca.crt")); string(now) != string(ca) || !names().Equal(leaf) {
		t.Error("a refused change touched the certificates")
	}
}

// An editor can save .env without a newline at its end. What an upgrade adds
// went onto the last line, which spoiled the value there and was itself not
// found.
func TestInitScriptAddsToAFileWithoutAFinalNewline(t *testing.T) {
	_, env, _ := initScript{env: existingEnv + "MUSTRA_GUACAMOLE_JSON_SECRET=00ff", dockerMajor: "29", certs: []string{"ca.crt", "server.crt"},
		args: []string{"--ip", "192.0.2.7", "--public-hostname", "mustra.example.com"}}.run(t)
	if !strings.Contains(env, "\nMUSTRA_GUACAMOLE_JSON_SECRET=00ff\nMUSTRA_PUBLIC_URL=https://mustra.example.com\n") {
		t.Errorf("got:\n%s", env)
	}
}

// Given the whole address, it wrote https://https://… and every install link
// was refused later. A port belongs in the URL and not in the certificate.
func TestInitScriptPublicHostname(t *testing.T) {
	out, env, _ := initScript{dockerMajor: "29", args: []string{"--ip", "192.0.2.7", "--public-hostname", "https://mustra.example.com"}, wantExitCode: 2}.run(t)
	if env != "" || !strings.Contains(out, "the name only") {
		t.Errorf("wrote %q and said %q", env, out)
	}
	_, env, args := initScript{dockerMajor: "29", args: []string{"--ip", "192.0.2.7", "--public-hostname", "mustra.example.com:8443"}}.run(t)
	if args != "192.0.2.7 mustra.example.com" || !strings.Contains(env, "\nMUSTRA_PUBLIC_URL=https://mustra.example.com:8443\n") {
		t.Errorf("certificate for %q", args)
	}
}

// With an address that is none, gen-certs.sh ended without a word, and so did
// init.sh, which runs it.
func TestGenCertsSaysWhatIsWrong(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not available")
	}
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available")
	}
	script, err := os.ReadFile("deploy/nats/gen-certs.sh")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "gen-certs.sh"), script, 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(bash, filepath.Join(dir, "gen-certs.sh"), "192.0.2.300").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "IP:192.0.2.300") || !strings.Contains(string(out), "error:") {
		t.Errorf("%v:\n%s", err, out)
	}
	left, _ := filepath.Glob(filepath.Join(dir, "certs", "server.*"))
	if len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}
