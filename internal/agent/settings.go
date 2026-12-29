package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"math/rand/v2"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/yara"
)

// Client configuration profiles, endpoint half.
//
// The server decides which profile covers this endpoint and pushes its
// settings with a "configure" command; the agent applies what is set,
// keeps it across restarts, and reports what it is running with in every
// facts message so the server can see drift rather than assume compliance.
// A setting the profile leaves at zero is left alone here, which is what
// lets a profile change one thing without resetting the rest.
//
// The sensor interval, log level and random delay of a profile replace the
// flags. Container update checks and the component scan are different,
// because they decide what the agent contacts and reads: there a flag set on
// the host wins, and the host's scan exclusions stay in force beside the
// profile's. The server cannot switch on what the host switched off.

type agentSettings struct {
	mu       sync.Mutex
	current  proto.AgentSettings
	interval time.Duration // effective sensor interval
}

// loadSettings applies what a previous run persisted, before the sensor
// loops start, so a restart does not fall back to the flags for a minute.
func (a *Agent) loadSettings() {
	a.settings.mu.Lock()
	defer a.settings.mu.Unlock()
	a.settings.interval = a.cfg.SensorInterval
	raw, err := a.store.LoadSettings()
	if err != nil || len(raw) == 0 {
		return
	}
	var s proto.AgentSettings
	if json.Unmarshal(raw, &s) != nil {
		return
	}
	if err := s.CheckScanSettings(); err != nil {
		a.logger.Warn("stored scan settings ignored", "error", err)
		s.ContainerUpdateChecks, s.SBOMRoots, s.SBOMExclude, s.SBOMIntervalSeconds = "", nil, nil, 0
	}
	a.settings.current = s
	a.containers.setChecksOff(s.ContainerUpdateChecks == proto.SettingOff)
	if s.SensorIntervalSeconds >= 5 && s.SensorIntervalSeconds <= maxSensorIntervalSeconds {
		a.settings.interval = time.Duration(s.SensorIntervalSeconds) * time.Second
		a.cfg.SensorInterval = a.settings.interval
	}
	if lvl, ok := parseLogLevel(s.LogLevel); ok && a.cfg.LogLevel != nil {
		a.cfg.LogLevel.Set(lvl)
	}
	a.logger.Info("client profile settings restored", "profile", s.Profile, "sensor_interval", a.settings.interval, "log_level", s.LogLevel, "random_delay_seconds", s.RandomDelaySeconds)
}

// maxSensorIntervalSeconds is the longest a sensor may go between reports:
// a day. A larger value (the server bounds it too) silences an endpoint's
// telemetry for all practical purposes, which is a way to hide it.
const maxSensorIntervalSeconds = 24 * 60 * 60

// applySettings is the "configure" command. It changes only what the
// profile sets, persists the merged result, and republishes facts.
func (a *Agent) applySettings(ctx context.Context, in proto.AgentSettings, chans map[proto.SensorKind]chan time.Duration) error {
	if err := in.CheckScanSettings(); err != nil {
		return err
	}
	a.settings.mu.Lock()
	cur := a.settings.current
	if in.SensorIntervalSeconds != 0 {
		if in.SensorIntervalSeconds < 5 || in.SensorIntervalSeconds > maxSensorIntervalSeconds {
			a.settings.mu.Unlock()
			return errBadInterval
		}
		cur.SensorIntervalSeconds = in.SensorIntervalSeconds
		a.settings.interval = time.Duration(in.SensorIntervalSeconds) * time.Second
	}
	if in.LogLevel != "" {
		lvl, ok := parseLogLevel(in.LogLevel)
		if !ok {
			a.settings.mu.Unlock()
			return errBadLogLevel
		}
		cur.LogLevel = strings.ToLower(in.LogLevel)
		if a.cfg.LogLevel != nil {
			a.cfg.LogLevel.Set(lvl)
		}
	}
	if in.RandomDelaySeconds >= 0 {
		cur.RandomDelaySeconds = in.RandomDelaySeconds
	}
	if in.ContainerUpdateChecks != "" {
		cur.ContainerUpdateChecks = in.ContainerUpdateChecks
		a.containers.setChecksOff(in.ContainerUpdateChecks == proto.SettingOff)
	}
	if len(in.SBOMRoots) > 0 {
		cur.SBOMRoots = in.SBOMRoots
	}
	if len(in.SBOMExclude) > 0 {
		cur.SBOMExclude = in.SBOMExclude
	}
	rescheduleSBOM := in.SBOMIntervalSeconds != 0 && in.SBOMIntervalSeconds != cur.SBOMIntervalSeconds
	if rescheduleSBOM {
		cur.SBOMIntervalSeconds = in.SBOMIntervalSeconds
	}
	cur.Profile = in.Profile
	a.settings.current = cur
	interval := a.settings.interval
	a.settings.mu.Unlock()

	if rescheduleSBOM {
		// Never waited for: the loop may be minutes into a scan.
		select {
		case a.sbomReschedule <- struct{}{}:
		default:
		}
	}
	if in.SensorIntervalSeconds != 0 {
		// Every periodic sensor except performance and the component scan,
		// which have their own cadence and are not what "sensor interval"
		// has ever meant: a scan of the disk every minute, or one on a host
		// that turned them off, is not what the profile asked for.
		for kind, ch := range chans {
			if kind == proto.SensorPerformance || kind == proto.SensorSBOM {
				continue
			}
			setInterval(ch, interval)
		}
	}
	if raw, err := json.Marshal(cur); err == nil {
		if err := a.store.SaveSettings(raw); err != nil {
			a.logger.Warn("persist settings failed", "error", err)
		}
	}
	a.logger.Info("client profile applied", "profile", cur.Profile, "sensor_interval", interval, "log_level", cur.LogLevel, "random_delay_seconds", cur.RandomDelaySeconds)
	go a.sendFacts(context.WithoutCancel(ctx))
	return nil
}

// currentSettings is what facts report: the effective values, whether
// they came from a profile or from the flags the agent started with.
func (a *Agent) currentSettings() *proto.AgentSettings {
	a.settings.mu.Lock()
	defer a.settings.mu.Unlock()
	out := a.settings.current
	out.SensorIntervalSeconds = int(a.settings.interval / time.Second)
	if out.LogLevel == "" && a.cfg.LogLevel != nil {
		out.LogLevel = strings.ToLower(a.cfg.LogLevel.Level().String())
	}
	out.NoRemoteCode = a.noRemoteCode
	out.RecursiveGlobs = true
	out.YaraLevel = yara.Level
	out.RevealLevel = proto.RevealLevel
	out.RevealIndex = a.revealIndex.exists()
	out.ProtectsBroker = true
	out.HostSet = nil
	if a.cfg.NoContainerUpdateChecks {
		out.HostSet = append(out.HostSet, proto.HostSetContainerChecks)
		out.ContainerUpdateChecks = proto.SettingOff
	} else if out.ContainerUpdateChecks == "" {
		out.ContainerUpdateChecks = proto.SettingOn
	}
	if len(a.cfg.SBOMRoots) > 0 {
		out.HostSet = append(out.HostSet, proto.HostSetSBOMRoots)
		// Bounded like a profile's: this goes out with every facts message.
		out.SBOMRoots = a.cfg.SBOMRoots[:min(len(a.cfg.SBOMRoots), proto.MaxSBOMRoots)]
	}
	if a.cfg.SBOMInterval != 0 {
		out.HostSet = append(out.HostSet, proto.HostSetSBOMInterval)
	}
	if every := a.sbomIntervalLocked(); every < 0 {
		out.SBOMIntervalSeconds = proto.SBOMIntervalOff
	} else {
		out.SBOMIntervalSeconds = max(1, int(every/time.Second))
	}
	return &out
}

// sbomInterval is how often the component scan runs; negative means only on
// request.
func (a *Agent) sbomInterval() time.Duration {
	a.settings.mu.Lock()
	defer a.settings.mu.Unlock()
	return a.sbomIntervalLocked()
}

func (a *Agent) sbomIntervalLocked() time.Duration {
	switch n := a.settings.current.SBOMIntervalSeconds; {
	case a.cfg.SBOMInterval != 0:
		return a.cfg.SBOMInterval
	case n < 0:
		return -1
	case n > 0:
		return time.Duration(n) * time.Second
	}
	return sbomDefaultInterval
}

// sbomConfig is what the next component scan searches.
func (a *Agent) sbomConfig() sbomConfig {
	a.settings.mu.Lock()
	roots, exclude := a.settings.current.SBOMRoots, a.settings.current.SBOMExclude
	a.settings.mu.Unlock()
	cfg := sbomConfig{Roots: a.cfg.SBOMRoots, HostExclude: a.sbomExcludes(), Exclude: sbomLocalPaths(exclude)}
	if len(cfg.Roots) == 0 {
		cfg.Roots = sbomLocalPaths(roots)
		cfg.ServerRoots = len(cfg.Roots) > 0
	}
	if !a.cfg.NoContainerImageScan && a.cfg.DataDir != "" {
		cfg.Images = &imageScanner{engines: a.containers.engines, dir: filepath.Dir(a.cfg.DataDir), logger: a.logger}
	}
	return cfg
}

// sbomLocalPaths keeps the paths written for this operating system: one
// profile can cover Windows and Linux endpoints.
func sbomLocalPaths(paths []string) []string {
	var out []string
	for _, p := range paths {
		if p != proto.SBOMPathsDefault && proto.IsWindowsPath(p) == (runtime.GOOS == "windows") {
			out = append(out, p)
		}
	}
	return out
}

// randomDelay is the wait before a sensor publish, zero when no profile
// asked for one.
func (a *Agent) randomDelay() time.Duration {
	a.settings.mu.Lock()
	d := a.settings.current.RandomDelaySeconds
	a.settings.mu.Unlock()
	if d <= 0 {
		return 0
	}
	return time.Duration(rand.IntN(d*1000)) * time.Millisecond
}

func parseLogLevel(s string) (slog.Level, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "debug":
		return slog.LevelDebug, true
	case "info":
		return slog.LevelInfo, true
	case "warn", "warning":
		return slog.LevelWarn, true
	case "error":
		return slog.LevelError, true
	}
	return 0, false
}

type settingsError string

func (e settingsError) Error() string { return string(e) }

const (
	errBadInterval settingsError = "sensor_interval_seconds must be between 5 and 86400"
	errBadLogLevel settingsError = "log_level must be debug, info, warn or error"
)
