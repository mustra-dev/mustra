package agent

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/imageregistry"
	"github.com/mustra-dev/mustra/internal/proto"
)

func settingsAgent(t *testing.T, cfg Config) *Agent {
	t.Helper()
	cfg.DataDir = filepath.Join(t.TempDir(), "agent.db")
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	a := New(cfg)
	store, err := OpenStore(cfg.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	a.store = store
	a.pub = newDurablePublisher(&gonats.Conn{}, nil, store, cfg.Logger) // never connected: facts are buffered
	a.loadSettings()
	return a
}

func localPath(p string) string {
	if runtime.GOOS == "windows" {
		return `C:` + filepath.FromSlash(p)
	}
	return p
}

func TestProfileScanSettings(t *testing.T) {
	a := settingsAgent(t, Config{})
	before := a.currentSettings()
	if before.ContainerUpdateChecks != "on" || before.SBOMIntervalSeconds != 86400 || len(before.HostSet) != 0 || !before.RecursiveGlobs {
		t.Fatalf("defaults: %+v", before)
	}
	other := `C:\Apps`
	if runtime.GOOS == "windows" {
		other = "/opt"
	}
	in := proto.AgentSettings{ContainerUpdateChecks: "off", SBOMRoots: []string{localPath("/srv"), other}, SBOMExclude: []string{localPath("/srv/old")}, SBOMIntervalSeconds: 7200}
	// Applied while nothing reads the loops' channels, as during a long scan.
	if err := a.applySettings(context.Background(), in, nil); err != nil {
		t.Fatal(err)
	}
	if !a.containers.checksOff.Load() || a.sbomInterval() != 2*time.Hour {
		t.Errorf("not applied: %+v", a.currentSettings())
	}
	cfg := a.sbomConfig()
	if !cfg.ServerRoots || !slices.Equal(cfg.Roots, []string{localPath("/srv")}) || !slices.Equal(cfg.Exclude, []string{localPath("/srv/old")}) {
		t.Errorf("scan config: %+v", cfg)
	}
	if len(a.sbomReschedule) != 1 {
		t.Error("the scan loop was not told")
	}
	// An unset field changes nothing, now and after a restart.
	if err := a.applySettings(context.Background(), proto.AgentSettings{LogLevel: "warn"}, nil); err != nil {
		t.Fatal(err)
	}
	b := &Agent{cfg: a.cfg, logger: a.logger, store: a.store, containers: newContainerCollector(true, a.logger)}
	b.loadSettings()
	for _, x := range []*Agent{a, b} {
		if s := x.currentSettings(); s.ContainerUpdateChecks != "off" || s.SBOMIntervalSeconds != 7200 || len(s.SBOMRoots) != 2 || !x.containers.checksOff.Load() {
			t.Errorf("settings lost: %+v", s)
		}
	}
	back := proto.AgentSettings{ContainerUpdateChecks: "on", SBOMRoots: []string{"default"}, SBOMExclude: []string{"default"}, SBOMIntervalSeconds: -1}
	if err := a.applySettings(context.Background(), back, nil); err != nil {
		t.Fatal(err)
	}
	if cfg := a.sbomConfig(); a.containers.checksOff.Load() || a.sbomInterval() >= 0 || len(cfg.Roots) != 0 || cfg.ServerRoots || len(cfg.Exclude) != 0 {
		t.Errorf("not undone: %+v %+v", a.currentSettings(), cfg)
	}
}

func TestHostFlagsWinOverAProfile(t *testing.T) {
	a := settingsAgent(t, Config{NoContainerUpdateChecks: true, SBOMInterval: -1, SBOMRoots: []string{"/host"}, SBOMExclude: []string{"/host/private"}})
	in := proto.AgentSettings{ContainerUpdateChecks: "on", SBOMIntervalSeconds: 3600, SBOMRoots: []string{localPath("/")}, SBOMExclude: []string{localPath("/x")}}
	if err := a.applySettings(context.Background(), in, nil); err != nil {
		t.Fatal(err)
	}
	cfg, s := a.sbomConfig(), a.currentSettings()
	if a.containers.checker != nil || a.sbomInterval() >= 0 || cfg.ServerRoots || !slices.Equal(cfg.Roots, []string{"/host"}) {
		t.Errorf("a profile changed what the host set: %+v", cfg)
	}
	if !slices.Contains(cfg.HostExclude, "/host/private") || !slices.Equal(cfg.Exclude, []string{localPath("/x")}) {
		t.Errorf("exclusions do not add up: %+v", cfg)
	}
	if s.ContainerUpdateChecks != "off" || s.SBOMIntervalSeconds != -1 || !slices.Equal(s.SBOMRoots, []string{"/host"}) ||
		!slices.Equal(s.HostSet, []string{"container_update_checks", "sbom_roots", "sbom_interval_seconds"}) {
		t.Errorf("reported: %+v", s)
	}
	res := a.handleCommand(context.Background(), []byte(`{"cmd":"set_sensor_interval","sensor":"sbom","interval_seconds":60}`),
		map[proto.SensorKind]chan time.Duration{proto.SensorSBOM: make(chan time.Duration, 1)})
	if res.OK {
		t.Error("set_sensor_interval turned a scan back on that the host switched off")
	}
}

// A profile's sensor interval used to reach the disk scan too: every minute
// for the processes meant every ten for the scan, even on a host that had
// turned it off.
func TestSensorIntervalLeavesTheComponentScanAlone(t *testing.T) {
	a := settingsAgent(t, Config{})
	chans := map[proto.SensorKind]chan time.Duration{proto.SensorSBOM: make(chan time.Duration, 1), proto.SensorProcesses: make(chan time.Duration, 1)}
	if err := a.applySettings(context.Background(), proto.AgentSettings{SensorIntervalSeconds: 60}, chans); err != nil {
		t.Fatal(err)
	}
	if len(chans[proto.SensorSBOM]) != 0 || len(chans[proto.SensorProcesses]) != 1 {
		t.Error("the sensor interval went to the wrong loops")
	}
}

func TestAgentRefusesBadScanSettings(t *testing.T) {
	a := settingsAgent(t, Config{})
	if err := a.applySettings(context.Background(), proto.AgentSettings{SBOMIntervalSeconds: 60, ContainerUpdateChecks: "off"}, nil); err == nil {
		t.Error("an interval under the bound was applied")
	}
	if a.containers.checksOff.Load() || a.currentSettings().SBOMIntervalSeconds != 86400 {
		t.Error("a refused profile was applied in part")
	}
	if err := a.store.SaveSettings([]byte(`{"container_update_checks":"off","sbom_roots":["../x"],"log_level":"warn"}`)); err != nil {
		t.Fatal(err)
	}
	a.loadSettings()
	if s := a.currentSettings(); len(s.SBOMRoots) != 0 || s.LogLevel != "warn" {
		t.Errorf("stored settings not checked: %+v", s)
	}
}

func TestContainerChecksOffAsksNoRegistry(t *testing.T) {
	asked := false
	f := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked = true }))
	defer f.Close()
	host := strings.TrimPrefix(f.URL, "https://")
	c := &containerCollector{checker: imageregistry.New(slog.Default(), imageregistry.Options{Client: f.Client()}), logger: slog.Default()}
	c.setChecksOff(true)
	seen := []seenContainer{{info: proto.ContainerInfo{Image: host + "/app:latest"}, digests: []string{host + "/app@" + digestOld}}}
	if got := c.rate(context.Background(), seen); got[0].Update != proto.ContainerNotChecked {
		t.Errorf("rated %+v", got[0])
	}
	if asked {
		t.Error("the registry was asked")
	}
}
