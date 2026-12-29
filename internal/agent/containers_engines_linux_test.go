package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// userRuntime is a /run/user of our own with this account's directory in it.
func userRuntime(t *testing.T) (root, home string) {
	t.Helper()
	root, err := os.MkdirTemp("", "ru")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	home = filepath.Join(root, strconv.Itoa(os.Getuid()))
	if err := os.MkdirAll(filepath.Join(home, "podman"), 0o700); err != nil {
		t.Fatal(err)
	}
	return root, home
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

func userCollector(root string, sockets ...string) *containerCollector {
	return &containerCollector{sockets: sockets, logger: slog.New(slog.DiscardHandler),
		more: func(l *slog.Logger) []containerEngine { return userEnginesIn(root, l) }}
}

func names(list []proto.ContainerInfo) string {
	var out []string
	for _, c := range list {
		out = append(out, c.Engine+"/"+c.EngineUser+"/"+c.Name)
	}
	return strings.Join(out, " ")
}

func TestUserEnginesAreReadAndLabelled(t *testing.T) {
	root, home := userRuntime(t)
	me := accountName(uint32(os.Getuid()))
	serveSocket(t, filepath.Join(home, "docker.sock"), containersNamed("mine"))
	serveSocket(t, filepath.Join(home, "podman", "podman.sock"), containersNamed("pod"))
	host := filepath.Join(root, "host.sock")
	serveSocket(t, host, containersNamed("system"))
	got, err := userCollector(root, host).collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := "docker//system docker/" + me + "/mine podman/" + me + "/pod"; names(got) != want {
		t.Errorf("got %s, want %s", names(got), want)
	}
}

func TestUserEngineSocketMustBeTheirs(t *testing.T) {
	root, home := userRuntime(t)
	elsewhere := filepath.Join(root, "privileged.sock")
	reached := false
	serveSocket(t, elsewhere, func(w http.ResponseWriter, r *http.Request) { reached = true; containersNamed("stolen")(w, r) })

	check := func(what string) {
		t.Helper()
		if got := userEnginesIn(root, slog.New(slog.DiscardHandler)); len(got) != 0 {
			t.Errorf("%s was accepted", what)
		}
		if got, err := userCollector(root).collect(context.Background()); err != nil || len(got) != 0 || reached {
			t.Errorf("%s: %v %v reached=%v", what, got, err, reached)
		}
	}
	sock := filepath.Join(home, "docker.sock")
	if err := os.Symlink(elsewhere, sock); err != nil {
		t.Fatal(err)
	}
	check("a link to another socket")
	os.Remove(sock)
	if err := os.WriteFile(sock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check("a regular file")
	os.Remove(sock)

	// A link in the middle of the path.
	os.Remove(filepath.Join(home, "podman"))
	other := filepath.Join(root, "other")
	os.Mkdir(other, 0o700)
	serveSocket(t, filepath.Join(other, "podman.sock"), func(w http.ResponseWriter, r *http.Request) { reached = true })
	os.Symlink(other, filepath.Join(home, "podman"))
	check("a linked directory")
	os.Remove(filepath.Join(home, "podman"))

	// A directory that says it is somebody else's.
	theirs := filepath.Join(root, strconv.Itoa(os.Getuid()+1))
	os.Mkdir(theirs, 0o700)
	serveSocket(t, filepath.Join(theirs, "docker.sock"), func(w http.ResponseWriter, r *http.Request) { reached = true })
	check("a socket of another owner")
}

// The socket is swapped for a link after it was found and before it is used.
func TestUserEngineSwappedSocketIsNotFollowed(t *testing.T) {
	root, home := userRuntime(t)
	sock := filepath.Join(home, "docker.sock")
	serveSocket(t, sock, containersNamed("mine"))
	engines := userEnginesIn(root, slog.New(slog.DiscardHandler))
	if len(engines) != 1 {
		t.Fatalf("found %d", len(engines))
	}
	elsewhere := filepath.Join(root, "privileged.sock")
	serveSocket(t, elsewhere, func(http.ResponseWriter, *http.Request) { t.Error("the other socket was reached") })
	os.Remove(sock)
	os.Symlink(elsewhere, sock)
	if got, err := readEngine(context.Background(), engines[0]); err == nil {
		t.Errorf("read %+v", got)
	}
}

func TestUserEngineCannotHideOrFloodTheHost(t *testing.T) {
	root, home := userRuntime(t)
	host := filepath.Join(root, "host.sock")
	serveSocket(t, host, containersNamed("system"))
	long := strings.Repeat("\x01", 4000)
	hostile := map[string]http.HandlerFunc{
		"never answers": func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() },
		"not JSON":      func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "<html>") },
		"an error":      func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) },
		"a redirect":    func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "http://127.0.0.1:1/", 302) },
		"endless": func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprint(w, `[{"Names":["`)
			for r.Context().Err() == nil {
				if _, err := fmt.Fprint(w, strings.Repeat("x", 1<<16)); err != nil {
					return
				}
			}
		},
		"huge rows": func(w http.ResponseWriter, r *http.Request) {
			var out []map[string]any
			for range 5000 {
				out = append(out, map[string]any{"Id": "x", "Names": []string{long}, "Image": long, "Status": long, "State": long})
			}
			_ = json.NewEncoder(w).Encode(out)
		},
	}
	for what, h := range hostile {
		t.Run(what, func(t *testing.T) {
			sock := filepath.Join(home, "docker.sock")
			l, err := net.Listen("unix", sock)
			if err != nil {
				t.Fatal(err)
			}
			srv := &http.Server{Handler: h}
			go srv.Serve(l)
			defer srv.Close()
			began := time.Now()
			got, err := userCollector(root, host).collect(context.Background())
			if err != nil || len(got) == 0 || got[0].Name != "system" {
				t.Fatalf("the host's containers: %+v, %v", got, err)
			}
			if raw, _ := json.Marshal(got); len(raw) > userEnginesTogether {
				t.Errorf("a snapshot of %d bytes", len(raw))
			}
			if time.Since(began) > userEngineTimeout+3*time.Second {
				t.Errorf("took %s", time.Since(began))
			}
		})
	}
}

// A rootless setup leaves the host engine's socket file behind.
func TestStaleHostSocketDoesNotHideUserEngines(t *testing.T) {
	root, home := userRuntime(t)
	stale := filepath.Join(root, "stale.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: stale, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	l.Close()
	serveSocket(t, filepath.Join(home, "docker.sock"), containersNamed("mine"))
	got, err := userCollector(root, stale).collect(context.Background())
	if err != nil || len(got) != 1 || got[0].Name != "mine" {
		t.Fatalf("got %+v, %v", got, err)
	}
}
