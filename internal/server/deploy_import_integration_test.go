package server

import (
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// importFixture imports from a local HTTPS server that answers with source.
func importFixture(t *testing.T, source http.HandlerFunc) (f *mcpFixture, pkg string, run func(ctx context.Context, sha string) *httptest.ResponseRecorder) {
	t.Helper()
	f = newMCPFixture(t)
	t.Setenv("MUSTRA_PACKAGE_FILE_DIR", t.TempDir())
	t.Setenv("MUSTRA_IMPORT_ALLOWED_HOSTS", "127.0.0.1")
	src := httptest.NewTLSServer(source)
	t.Cleanup(src.Close)
	oldClient, oldStall := importClient, importStall
	t.Cleanup(func() { importClient, importStall = oldClient, oldStall })
	importClient = func(allowed map[string]bool, timeout time.Duration) *http.Client {
		c := guardedHTTPClient(allowed, timeout)
		roots := x509.NewCertPool()
		roots.AddCert(src.Certificate())
		c.Transport.(*http.Transport).TLSClientConfig.RootCAs = roots
		return c
	}
	p, err := f.st.UpsertSoftwarePackage(f.ctx, store.SoftwarePackage{ID: idgen.New("pkg-"), Name: "Import " + f.host})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteSoftwarePackage(context.Background(), p.ID) })
	u := f.user(auth.PermDeployManage)
	return f, p.ID, func(ctx context.Context, sha string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/", strings.NewReader(`{"url":"`+src.URL+`/setup.bin","sha256":"`+sha+`"}`))
		r.SetPathValue("id", p.ID)
		w := httptest.NewRecorder()
		f.s.handleImportDeployFile(w, r.WithContext(auth.WithUser(ctx, u)))
		return w
	}
}

func (f *mcpFixture) packageFiles(id string) []store.PackageFile {
	f.t.Helper()
	files, err := f.st.ListPackageFiles(f.ctx, id)
	if err != nil {
		f.t.Fatal(err)
	}
	return files
}

// A large installer takes longer than anybody keeps a page open.
func TestAnImportGoesOnWhenThePageIsClosed(t *testing.T) {
	ctx, leave := context.WithCancel(context.Background())
	f, pkg, run := importFixture(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("first half, "))
		w.(http.Flusher).Flush()
		leave()
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte("second half"))
	})
	if w := run(ctx, ""); w.Code != http.StatusOK {
		t.Errorf("answered %d: %s", w.Code, w.Body)
	}
	files := f.packageFiles(pkg)
	if len(files) != 1 || files[0].SizeBytes != int64(len("first half, second half")) {
		t.Fatalf("in the library: %+v", files)
	}
}

// What goes on is not stopped however long it takes; what has stopped is,
// and the operator is told which of the things that can go wrong it was.
func TestAnImportStopsOnlyWhenTheSourceDoes(t *testing.T) {
	stop := make(chan struct{})
	var mode atomic.Value
	mode.Store("slow")
	f, pkg, run := importFixture(t, func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case "slow":
			for range 8 {
				_, _ = w.Write([]byte("x"))
				w.(http.Flusher).Flush()
				time.Sleep(300 * time.Millisecond)
			}
		case "whole":
			_, _ = w.Write([]byte("x"))
		case "stall":
			_, _ = w.Write([]byte("x"))
			w.(http.Flusher).Flush()
			fallthrough
		case "silent":
			select {
			case <-stop:
			case <-r.Context().Done():
			}
		case "cut":
			w.Header().Set("Content-Length", "100")
			_, _ = w.Write([]byte("x"))
		}
	})
	defer close(stop)
	// Longer than a busy machine takes to connect, shorter than the download.
	importStall = 2 * time.Second
	if w := run(context.Background(), ""); w.Code != http.StatusOK {
		t.Errorf("a slow download: %d: %s", w.Code, w.Body)
	}
	for m, want := range map[string]string{"stall": "sent nothing for", "silent": "sent nothing for", "cut": "before it was complete"} {
		mode.Store(m)
		if importStall = 2 * time.Second; m == "cut" {
			importStall = time.Minute
		}
		if w := run(context.Background(), ""); w.Code < 400 || !strings.Contains(w.Body.String(), want) {
			t.Errorf("%s: %d: %s, want %q", m, w.Code, w.Body, want)
		}
	}
	mode.Store("whole")
	importStall = time.Minute
	if w := run(context.Background(), strings.Repeat("0", 64)); w.Code != 400 || !strings.Contains(w.Body.String(), "SHA-256") {
		t.Errorf("another file than expected: %d: %s", w.Code, w.Body)
	}
	if files := f.packageFiles(pkg); len(files) != 1 {
		t.Errorf("%d files in the library, want the one that arrived", len(files))
	}
	if left, _ := os.ReadDir(packageFileDir()); len(left) != 1 {
		t.Errorf("%d files on disk, want 1", len(left))
	}
}

type importTrip func(*http.Request) (*http.Response, error)

func (f importTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type importBody func([]byte) (int, error)

func (f importBody) Read(p []byte) (int, error) { return f(p) }

// Giving up on a silent source makes it end its answer, and that end can be
// read before the connection is closed: the file then looks complete.
func TestAStalledImportThatEndsCleanlyIsNotAFile(t *testing.T) {
	f, pkg, run := importFixture(t, func(http.ResponseWriter, *http.Request) {})
	importStall = 50 * time.Millisecond
	importClient = func(map[string]bool, time.Duration) *http.Client {
		return &http.Client{Transport: importTrip(func(r *http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(importBody(func([]byte) (int, error) {
				<-r.Context().Done()
				return 0, io.EOF
			}))}, nil
		})}
	}
	if w := run(context.Background(), ""); w.Code != 400 || !strings.Contains(w.Body.String(), "sent nothing for") {
		t.Errorf("%d: %s", w.Code, w.Body)
	}
	if files := f.packageFiles(pkg); len(files) != 0 {
		t.Errorf("in the library: %+v", files)
	}
}
