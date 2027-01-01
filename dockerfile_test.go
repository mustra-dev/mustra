package mustra

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// TestDockerfileCopiesAgentPackages keeps deploy/Dockerfile.server's agents
// stage in step with the agent's imports. That stage copies only the
// packages the agent needs, so server-only commits keep its build cache;
// nothing else builds it in CI, and a missing package surfaced only as a
// failed `init.sh --start` on a fresh install.
func TestDockerfileCopiesAgentPackages(t *testing.T) {
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not on PATH")
	}
	df, err := os.ReadFile("deploy/Dockerfile.server")
	if err != nil {
		t.Fatal(err)
	}
	copied := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^COPY ((?:cmd|internal)/[^ ]+)/ `).FindAllStringSubmatch(string(df), -1) {
		copied[m[1]] = true
	}
	const module = "github.com/mustra-dev/mustra/"
	for _, goos := range []string{"linux", "darwin", "windows"} {
		cmd := exec.Command(goBin, "list", "-deps", "./cmd/agent", "./cmd/mustra-tray")
		cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("go list for %s: %v", goos, err)
		}
		for _, pkg := range strings.Fields(string(out)) {
			if !strings.HasPrefix(pkg, module) {
				continue
			}
			dir := strings.TrimPrefix(pkg, module)
			covered := false
			for c := range copied {
				if dir == c || strings.HasPrefix(dir, c+"/") {
					covered = true
					break
				}
			}
			if !covered {
				t.Errorf("%s (GOOS=%s) is imported by the agent but not copied in deploy/Dockerfile.server", dir, goos)
			}
		}
	}
}

// TestServerImagesCanBackUp: the server runs pg_dump and psql for backups and
// restores. The image releases publish comes from Dockerfile.image, which once
// lacked them while Dockerfile.server, the one everybody builds from the
// checkout, had them: every backup on a published image failed.
func TestServerImagesCanBackUp(t *testing.T) {
	compose, err := os.ReadFile("deploy/docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\s*image: postgres:(\d+)`).FindSubmatch(compose)
	if m == nil {
		t.Fatal("no postgres image in deploy/docker-compose.yml")
	}
	client := "postgresql" + string(m[1]) + "-client"
	for _, name := range []string{"deploy/Dockerfile.server", "deploy/Dockerfile.image"} {
		raw, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		// Only the last stage is the image.
		stages := strings.Split(string(raw), "\nFROM ")
		var run strings.Builder
		for _, line := range strings.Split(stages[len(stages)-1], "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "#") {
				run.WriteString(line + "\n")
			}
		}
		if !regexp.MustCompile(`apk add [^&;]*` + client).MatchString(run.String()) {
			t.Errorf("%s does not install %s, so its image cannot take or restore a backup", name, client)
		}
	}
}
