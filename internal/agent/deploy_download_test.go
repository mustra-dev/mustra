//go:build !windows

package agent

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

func TestDeployDropsPartDownloads(t *testing.T) {
	r := deployTestRunner(t)
	cache := filepath.Join(filepath.Dir(r.a.cfg.DataDir), "deploy", "cache")
	os.MkdirAll(cache, 0o700)
	left := filepath.Join(cache, ".download-123")
	os.WriteFile(left, []byte("half"), 0o600)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "payload") }))
	defer server.Close()
	p := proto.DeployPackagePlan{PackageID: "app", Files: map[string]proto.PackageFileRef{"f": {Name: "a.bin", SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("payload"))), URL: server.URL}}}
	if _, err := r.stage(context.Background(), p, proto.DeployAction{RequireFiles: true}, proto.DeployStep{Files: []string{"f"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(left); err == nil {
		t.Error("the part of a download that was cut off is kept for ever")
	}
}

func TestDiskFull(t *testing.T) {
	full := fmt.Errorf("staging x: %w", &os.PathError{Op: "write", Path: "x", Err: syscall.ENOSPC})
	if !diskFull(full) || diskFull(errors.New("server said 503")) || diskFull(nil) {
		t.Error("a full disk is not told from another failure")
	}
	small := os.Getenv("MUSTRA_TEST_SMALL_DIR") // a filesystem of about 1 MB
	if small == "" {
		return
	}
	r := deployTestRunner(t)
	r.a.cfg.DataDir = filepath.Join(small, "state.db")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, 4<<20)) }))
	defer server.Close()
	p := proto.DeployPackagePlan{PackageID: "app", Files: map[string]proto.PackageFileRef{"f": {Name: "a.bin", SHA256: strings.Repeat("a", 64), URL: server.URL}}}
	_, err := r.stage(context.Background(), p, proto.DeployAction{RequireFiles: true}, proto.DeployStep{Files: []string{"f"}})
	var wait deployWait
	if err == nil || errors.As(err, &wait) || !strings.Contains(err.Error(), "not enough free disk space") {
		t.Errorf("a download that does not fit is tried again for ever: %v", err)
	}
}
