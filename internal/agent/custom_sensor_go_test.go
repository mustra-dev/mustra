package agent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/sensorbuild"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestGoSensorVerifiedCache(t *testing.T) {
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("LocalAppData", t.TempDir())
	data := []byte("artifact")
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { requests++; w.Write(data) }))
	defer srv.Close()
	a := &proto.SensorArtifact{OS: runtime.GOOS, Arch: runtime.GOARCH, File: proto.PackageFileRef{URL: srv.URL, SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Size: int64(len(data))}}
	for i := 0; i < 2; i++ {
		p := filepath.Join(t.TempDir(), "binary")
		if err := stageGoSensor(context.Background(), a, p); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(p)
		if string(b) != string(data) {
			t.Fatal("incorrect cached bytes")
		}
	}
	if requests != 1 {
		t.Fatalf("downloaded %d times", requests)
	}
	a.File.SHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("wrong")))
	if stageGoSensor(context.Background(), a, filepath.Join(t.TempDir(), "binary")) == nil {
		t.Fatal("accepted corrupt download")
	}
	a.Arch = "wrong"
	if stageGoSensor(context.Background(), a, filepath.Join(t.TempDir(), "binary")) == nil {
		t.Fatal("accepted wrong target")
	}
}

// Exercise the same executable staging, process scope, timeout and output path
// on each native CI runner; cross-compilation alone cannot establish these.
func TestGoSensorExecution(t *testing.T) {
	if os.Getenv("MUSTRA_GO_BUILD_TEST") != "1" {
		t.Skip("set MUSTRA_GO_BUILD_TEST=1 with pinned compiler")
	}
	limit := sensorbuild.Limit
	sensorbuild.Limit = 5 * time.Minute // a shared CI machine compiles slowly
	t.Cleanup(func() { sensorbuild.Limit = limit })
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("LocalAppData", t.TempDir())
	for _, tc := range []struct {
		name, source string
		timeout      bool
	}{
		{"output", `package main;import "fmt";func main(){fmt.Println("hello")}`, false},
		{"timeout", `package main;import "time";func main(){time.Sleep(time.Minute)}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			built := sensorbuild.Build(context.Background(), sensorbuild.Request{Source: tc.source, OS: runtime.GOOS, Arch: runtime.GOARCH})
			if built.Error != "" {
				t.Fatal(built.Error)
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(built.Data) }))
			defer srv.Close()
			a := &proto.SensorArtifact{OS: runtime.GOOS, Arch: runtime.GOARCH, File: proto.PackageFileRef{URL: srv.URL, SHA256: fmt.Sprintf("%x", sha256.Sum256(built.Data)), Size: int64(len(built.Data))}}
			// A program just built can take long to start on a busy Windows
			// machine, whose scanner reads it first.
			limit := 60
			if tc.timeout {
				limit = 2
			}
			result := executeCustomSensor(context.Background(), proto.CustomSensorDef{Artifact: a, Platform: proto.SensorPlatform{Language: "go"}, Revision: "revision", TimeoutSeconds: limit})
			if result.Revision != "revision" || result.TimedOut != tc.timeout {
				t.Fatalf("%+v", result)
			}
			if !tc.timeout && (result.Error != "" || result.Raw == nil || strings.TrimSpace(*result.Raw) != "hello") {
				t.Fatalf("%+v", result)
			}
		})
	}
}

// The time limit is for the sensor. On a slow link the first run used to
// spend it on the download, and reported that the collection timed out.
func TestGoSensorDownloadIsNotPartOfItsTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("stands a shell script in for the program")
	}
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	data := []byte("#!/bin/sh\necho hello\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(1500 * time.Millisecond)
		w.Write(data)
	}))
	defer srv.Close()
	def := proto.CustomSensorDef{Platform: proto.SensorPlatform{Language: "go"}, TimeoutSeconds: 1, Artifact: &proto.SensorArtifact{OS: runtime.GOOS, Arch: runtime.GOARCH,
		File: proto.PackageFileRef{URL: srv.URL, SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), Size: int64(len(data))}}}
	if res := executeCustomSensor(context.Background(), def); res.Error != "" || res.TimedOut || res.Raw == nil || *res.Raw != "hello\n" {
		t.Fatalf("after a slow download: %+v", res)
	}
	// Whoever gave up on the run is not kept waiting for the download.
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if res := executeCustomSensor(ctx, def); !strings.HasPrefix(res.Error, "download the sensor: ") || time.Since(start) > time.Second {
		t.Errorf("a run that was given up on: %+v after %s", res, time.Since(start))
	}
}
