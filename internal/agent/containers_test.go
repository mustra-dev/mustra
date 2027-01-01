package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

const (
	digestOld = "sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

// fakeEngine serves the Docker API on a unix socket and fails the test on
// anything but a read.
func fakeEngine(t *testing.T, routes map[string]string) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "engine")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("the sensor sent %s %s", r.Method, r.URL)
		}
		body, ok := routes[r.URL.RequestURI()]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return sock
}

func TestCollectFromEngine(t *testing.T) {
	sock := fakeEngine(t, map[string]string{
		"/containers/json?all=1": `[
			{"Id":"` + strings.Repeat("1", 64) + `","Names":["/web"],"Image":"sha256:` + strings.Repeat("d", 64) + `","ImageID":"sha256:` + strings.Repeat("d", 64) + `","State":"running","Status":"Up 3 days",
			 "Labels":{"com.docker.compose.project":"site","com.docker.compose.service":"web","com.docker.compose.project.config_files":"/srv/site/compose.yml","SECRET":"nope"}},
			{"Id":"` + strings.Repeat("2", 64) + `","Names":["/old"],"Image":"busybox","ImageID":"sha256:` + strings.Repeat("e", 64) + `","State":"exited","Status":"Exited (0)"},
			{"Id":"` + strings.Repeat("3", 64) + `","Names":["/api"],"Image":"mine:dev","ImageID":"sha256:` + strings.Repeat("f", 64) + `","State":"running","Status":"Up"}]`,
		"/containers/" + strings.Repeat("1", 64) + "/json":    `{"Config":{"Image":"nginx:1.27","Env":["SECRET=nope"]}}`,
		"/images/sha256:" + strings.Repeat("d", 64) + "/json": `{"RepoDigests":["nginx@` + digestOld + `"],"Config":{"Labels":{"org.opencontainers.image.source":"https://github.com/nginx/docker-nginx","org.opencontainers.image.version":"1.27.4"}}}`,
		"/images/sha256:" + strings.Repeat("e", 64) + "/json": `{"RepoDigests":[]}`,
	})
	c := &containerCollector{sockets: []string{filepath.Join(filepath.Dir(sock), "absent.sock"), sock}, logger: slog.New(slog.DiscardHandler)}
	got, err := c.collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].Name != "api" || got[1].Name != "web" || got[2].Name != "old" {
		t.Fatalf("running first, then by name: %+v", got)
	}
	web := got[1]
	// The list showed an ID; the tag moved. The configured reference is
	// what the container is really following.
	if web.Image != "nginx:1.27" || web.ImageDigest != digestOld || web.ComposeProject != "site" || web.ComposeService != "web" || web.ComposeFile != "/srv/site/compose.yml" || web.Source != "https://github.com/nginx/docker-nginx" || web.ImageVersion != "1.27.4" || web.ID != strings.Repeat("1", 12) {
		t.Errorf("web: %+v", web)
	}
	if web.Update != proto.ContainerNotChecked || !strings.Contains(web.UpdateDetail, "turned off") {
		t.Errorf("checks off: %+v", web)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "nope") {
		t.Errorf("secrets in the snapshot: %s", raw)
	}
}

func TestCollectNoEngineIsEmptyNotNull(t *testing.T) {
	c := &containerCollector{sockets: []string{filepath.Join(t.TempDir(), "absent.sock")}, logger: slog.New(slog.DiscardHandler)}
	got, err := c.collect(context.Background())
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("got %v, %v", got, err)
	}
	if raw, _ := json.Marshal(got); string(raw) != "[]" {
		t.Errorf("published %s", raw)
	}
}

// refusingSocket leaves a socket file nothing listens on.
func refusingSocket(t *testing.T, path string) {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	l.Close()
}

// A socket nothing answers on must not read as "no containers", or a daemon
// restart would empty the fleet view.
func TestCollectDeadEngineIsAnError(t *testing.T) {
	dir, err := os.MkdirTemp("", "engine")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "d.sock")
	refusingSocket(t, sock)
	c := &containerCollector{sockets: []string{sock}, logger: slog.New(slog.DiscardHandler)}
	if _, err := c.collect(context.Background()); err == nil {
		t.Fatal("no error from a dead engine")
	}
}

// TestLiveContainers runs against this machine's engine and the real
// registries. Opt-in: MUSTRA_LIVE_CONTAINERS=1 go test ./internal/agent -run LiveContainers -v
func TestLiveContainers(t *testing.T) {
	if os.Getenv("MUSTRA_LIVE_CONTAINERS") == "" {
		t.Skip("set MUSTRA_LIVE_CONTAINERS=1")
	}
	c := newContainerCollector(true, slog.Default())
	got, err := c.collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range got {
		t.Logf("%-32s %-44s %-16s newer=%q/%q %s", r.Name, r.Image, r.Update, r.NewerTag, r.NewerTagInMajor, r.UpdateDetail)
	}
}
