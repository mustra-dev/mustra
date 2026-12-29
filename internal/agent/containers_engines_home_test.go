//go:build darwin || linux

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

// macHome is a /Users and a /var/folders of our own, with this account's
// folders in them.
func macHome(t *testing.T) (root, home, temp string) {
	t.Helper()
	// Not the temporary directory: on macOS its path alone nearly fills the 104
	// bytes a socket's address has.
	root, err := os.MkdirTemp("/tmp", "mh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	if root, err = filepath.EvalSymlinks(root); err != nil { // macOS: /var is a link
		t.Fatal(err)
	}
	home, temp = filepath.Join(root, "U", "me"), filepath.Join(root, "f", "ab", "cd")
	for _, d := range []string{filepath.Join(home, ".docker", "run"), filepath.Join(home, ".colima", "work"), filepath.Join(temp, "T", "podman")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return root, home, temp
}

func macCollector(root string, firstUID uint32, sockets ...string) *containerCollector {
	return &containerCollector{sockets: sockets, logger: slog.New(slog.DiscardHandler), more: func(l *slog.Logger) []containerEngine {
		return homeEngines(filepath.Join(root, "U"), filepath.Join(root, "f"), firstUID, l)
	}}
}

func uidOfThisTest() uint32 { return uint32(os.Getuid()) } // #nosec G115 -- a uid

func TestHomeEnginesAreReadAndLabelled(t *testing.T) {
	root, home, temp := macHome(t)
	me := accountName(uidOfThisTest())
	desktop := filepath.Join(home, ".docker", "run", "docker.sock")
	serveSocket(t, desktop, containersNamed("desktop"))
	serveSocket(t, filepath.Join(home, ".colima", "work", "docker.sock"), containersNamed("colima"))
	serveSocket(t, filepath.Join(temp, "T", "podman", "podman-machine-default-api.sock"), containersNamed("pod"))
	// Docker Desktop's default socket is a link to the user's own.
	link := filepath.Join(root, "docker.sock")
	if err := os.Symlink(desktop, link); err != nil {
		t.Fatal(err)
	}
	got, err := macCollector(root, 0, link).collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := "docker/" + me + "/desktop docker/" + me + "/colima podman/" + me + "/pod"; names(got) != want {
		t.Errorf("got %s, want %s", names(got), want)
	}
	// A folder of a system account is nobody's home.
	if got := homeEngines(filepath.Join(root, "U"), filepath.Join(root, "f"), uidOfThisTest()+1, slog.New(slog.DiscardHandler)); len(got) != 0 {
		t.Errorf("a system account's folder was searched: %v", got)
	}
}

func TestHomeEngineSocketMustBeTheirs(t *testing.T) {
	root, home, _ := macHome(t)
	reached := false
	steal := func(w http.ResponseWriter, r *http.Request) { reached = true; containersNamed("stolen")(w, r) }
	elsewhere := filepath.Join(root, "x")
	if err := os.Mkdir(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	serveSocket(t, filepath.Join(elsewhere, "docker.sock"), steal)
	check := func(what string) {
		t.Helper()
		got, err := macCollector(root, 0).collect(context.Background())
		if err != nil || len(got) != 0 || reached {
			t.Errorf("%s was used: %v %v reached=%v", what, got, err, reached)
		}
	}
	link := func(target, at string) {
		t.Helper()
		if err := os.RemoveAll(at); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, at); err != nil {
			t.Fatal(err)
		}
	}
	run := filepath.Join(home, ".docker", "run")
	link(filepath.Join(elsewhere, "docker.sock"), filepath.Join(run, "docker.sock"))
	check("a link to another socket")
	link(elsewhere, run)
	check("a socket behind a linked folder")
	link(elsewhere, filepath.Join(home, ".colima", "work"))
	check("a socket behind a linked profile")
	link(elsewhere, filepath.Join(home, ".colima"))
	check("a socket behind a linked first folder")
	os.Remove(run)
	if err := os.Mkdir(run, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(run, "docker.sock"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check("a regular file")
	link(home, filepath.Join(root, "U", "other"))
	check("a linked home")

	// Swapped between the check and the connection: whoever answers has to
	// be the user, and nothing is sent when not.
	conn, err := dialHomeSocket(context.Background(), elsewhere, filepath.Join(elsewhere, "docker.sock"), uidOfThisTest())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if peerIs(conn, uidOfThisTest()) != nil || peerIs(conn, uidOfThisTest()+1) == nil {
		t.Error("the listening process is not told apart")
	}
	if checkHomeSocket(elsewhere, []string{"docker.sock"}, uidOfThisTest()+1) == nil {
		t.Error("another account's socket was accepted")
	}
}

func serveSocket(t *testing.T, path string, h http.HandlerFunc) {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
}

func containersNamed(names ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/containers/json" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var out []map[string]any
		for _, n := range names {
			out = append(out, map[string]any{"Id": n, "Names": []string{"/" + n}, "Image": "nginx", "State": "running"})
		}
		_ = json.NewEncoder(w).Encode(out)
	}
}

func names(list []proto.ContainerInfo) string {
	var out []string
	for _, c := range list {
		out = append(out, c.Engine+"/"+c.EngineUser+"/"+c.Name)
	}
	return strings.Join(out, " ")
}
