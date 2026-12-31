package agent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

// A Go sensor from its download to its output. In a container started with
// --tmpfs /tmp:noexec this is the case that failed.
func TestAGoSensorRunsFromWhereItIsStaged(t *testing.T) {
	program, err := os.ReadFile("/usr/bin/pwd")
	if err != nil {
		t.Skip(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(program) }))
	defer srv.Close()
	if os.Getenv("HOME") == "" {
		t.Setenv("HOME", t.TempDir())
	}
	t.Setenv("XDG_CACHE_HOME", t.TempDir())
	res := executeCustomSensor(context.Background(), proto.CustomSensorDef{
		Platform: proto.SensorPlatform{Language: "go"},
		Artifact: &proto.SensorArtifact{OS: runtime.GOOS, Arch: runtime.GOARCH, File: proto.PackageFileRef{
			Name: "sensor", URL: srv.URL, Size: int64(len(program)), SHA256: fmt.Sprintf("%x", sha256.Sum256(program))}},
	})
	if res.Error != "" || res.Raw == nil || !strings.Contains(*res.Raw, "mustra-sensor-") {
		t.Errorf("%+v", res)
	}
}
