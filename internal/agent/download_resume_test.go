package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

func fastDownloads(t *testing.T, stall time.Duration) {
	t.Helper()
	s, p := downloadStall, downloadPause
	downloadStall, downloadPause = stall, time.Millisecond
	t.Cleanup(func() { downloadStall, downloadPause = s, p })
}

func bigFile(url string) ([]byte, proto.PackageFileRef) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 40_000)
	return payload, proto.PackageFileRef{Name: "a.bin", URL: url, Size: int64(len(payload)), SHA256: fmt.Sprintf("%x", sha256.Sum256(payload))}
}

// cutOff serves payload in pieces: every connection breaks after piece bytes.
func cutOff(payload []byte, piece int, served *atomic.Int64) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		from := 0
		if h := r.Header.Get("Range"); h != "" {
			fmt.Sscanf(h, "bytes=%d-", &from)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, len(payload)-1, len(payload)))
			w.Header().Set("Content-Length", fmt.Sprint(len(payload)-from))
			w.WriteHeader(http.StatusPartialContent)
		} else {
			w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
		}
		n := min(piece, len(payload)-from)
		served.Add(int64(n))
		w.Write(payload[from : from+n])
	}
}

func TestDownloadGoesOnWhereItBroke(t *testing.T) {
	fastDownloads(t, time.Minute)
	payload, f := bigFile("")
	var served atomic.Int64
	srv := httptest.NewServer(cutOff(payload, 100_000, &served))
	defer srv.Close()
	f.URL = srv.URL
	dst := filepath.Join(t.TempDir(), "a")
	if err := downloadAndVerify(context.Background(), f, dst); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dst); !bytes.Equal(got, payload) {
		t.Error("the file is not what was served")
	}
	if n := served.Load(); n != int64(len(payload)) {
		t.Errorf("%d bytes were sent for a file of %d", n, len(payload))
	}
}

// A proxy may answer a range with the whole file.
func TestDownloadWithoutRanges(t *testing.T) {
	fastDownloads(t, time.Minute)
	payload, f := bigFile("")
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
		if calls.Add(1) == 1 {
			w.Write(payload[:1000])
			return
		}
		w.Write(payload)
	}))
	defer srv.Close()
	f.URL = srv.URL
	if err := downloadAndVerify(context.Background(), f, filepath.Join(t.TempDir(), "a")); err != nil {
		t.Fatal(err)
	}
}

func TestDownloadThatStallsIsTakenUpAgain(t *testing.T) {
	fastDownloads(t, 100*time.Millisecond)
	payload, f := bigFile("")
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
			w.Write(payload[:1000])
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(payload))
	}))
	defer srv.Close()
	f.URL = srv.URL
	if err := downloadAndVerify(context.Background(), f, filepath.Join(t.TempDir(), "a")); err != nil {
		t.Fatal(err)
	}
}

func TestDownloadGivesUp(t *testing.T) {
	fastDownloads(t, time.Minute)
	payload, f := bigFile("")
	var calls atomic.Int64
	for name, h := range map[string]http.HandlerFunc{
		"nothing more comes": func(w http.ResponseWriter, r *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
				w.Write(payload[:1000])
				return
			}
			http.Error(w, "busy", http.StatusServiceUnavailable)
		},
		"the grant ended": func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusForbidden) },
		"another range than asked for": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Range", "bytes 5-9/10")
			w.WriteHeader(http.StatusPartialContent)
			w.Write([]byte("wrong"))
		},
		"too much": func(w http.ResponseWriter, r *http.Request) { w.Write(append(payload, 'x')) },
	} {
		srv := httptest.NewServer(h)
		f.URL = srv.URL
		if err := downloadAndVerify(context.Background(), f, filepath.Join(t.TempDir(), "a")); err == nil {
			t.Errorf("%s: taken for a finished download", name)
		}
		srv.Close()
	}
	if n := calls.Load(); n != 1+downloadRetries {
		t.Errorf("asked %d times", n)
	}
}

func TestDeployDownloadGoesOnAfterARestart(t *testing.T) {
	fastDownloads(t, time.Minute)
	payload, f := bigFile("")
	var served atomic.Int64
	srv := httptest.NewServer(cutOff(payload, len(payload), &served))
	defer srv.Close()
	f.URL = srv.URL
	p := proto.DeployPackagePlan{PackageID: "app", Files: map[string]proto.PackageFileRef{"f": f}}
	for name, part := range map[string][]byte{
		"half": payload[:300_000], "damaged": make([]byte, 300_000), "all": payload, "too long": append(bytes.Clone(payload), 'x'),
	} {
		r := deployTestRunner(t)
		cache := r.cacheDir()
		os.MkdirAll(cache, 0o700)
		os.WriteFile(partDownload(cache, f.SHA256), part, 0o600)
		served.Store(0)
		dir, err := r.stage(context.Background(), p, proto.DeployAction{RequireFiles: true}, proto.DeployStep{Files: []string{"f"}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got, _ := os.ReadFile(filepath.Join(dir, "a.bin")); !bytes.Equal(got, payload) {
			t.Errorf("%s: the staged file is not what was served", name)
		}
		if want := int64(len(payload) - 300_000); name == "half" && served.Load() != want {
			t.Errorf("%d bytes were sent for the %d that were missing", served.Load(), want)
		}
	}
}

// An endpoint that loses its connection keeps what it has, until the job ends.
func TestDeployKeepsAPartWhileItWaits(t *testing.T) {
	fastDownloads(t, time.Minute)
	payload, f := bigFile("")
	var calls atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Content-Length", fmt.Sprint(len(payload)))
			w.Write(payload[:1000])
			return
		}
		http.Error(w, "away", http.StatusBadGateway)
	}))
	defer srv.Close()
	f.URL = srv.URL
	r := deployTestRunner(t)
	p := proto.DeployPackagePlan{PackageID: "app", Files: map[string]proto.PackageFileRef{"f": f}}
	_, err := r.stage(context.Background(), p, proto.DeployAction{RequireFiles: true}, proto.DeployStep{Files: []string{"f"}})
	var wait deployWait
	if !errors.As(err, &wait) || strings.Contains(err.Error(), "does not match") {
		t.Fatalf("not a wait: %v", err)
	}
	part := partDownload(r.cacheDir(), f.SHA256)
	if st, err := os.Stat(part); err != nil || st.Size() != 1000 {
		t.Errorf("what was downloaded is gone: %v", err)
	}
	r.finish("cancelled", "")
	if _, err := os.Stat(part); err == nil {
		t.Error("the part of a job that ended stays on the disk")
	}
}
