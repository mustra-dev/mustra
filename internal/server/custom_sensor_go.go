package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/sensorbuild"
	"github.com/mustra-dev/mustra/internal/store"
)

// Serialize cache publication so concurrent saves cannot compile the same revision twice.
var goBuildMu sync.Mutex
var goArtifactID = regexp.MustCompile(`^[a-f0-9]{64}$`)

func goArtifactPath(key string) string { return filepath.Join(packageFileDir(), "go-sensors", key) }
func goRequest(c store.CustomSensor, platform, arch string) sensorbuild.Request {
	return sensorbuild.Request{Source: c.Commands[platform], OS: platform, Arch: arch}
}
func readGoArtifact(key string) ([]byte, error) {
	p := goArtifactPath(key)
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.Size() <= 0 || st.Size() > sensorbuild.MaxArtifact {
		return nil, fmt.Errorf("oversized Go artifact")
	}
	return os.ReadFile(p)
}
func (s *Server) buildGoSensors(ctx context.Context, c store.CustomSensor) error {
	hasGo := false
	for platform, source := range c.Commands {
		hasGo = hasGo || (c.Platform(platform).Language == "go" && strings.TrimSpace(source) != "")
	}
	if !hasGo {
		return nil
	}
	if !goBuildMu.TryLock() {
		return fmt.Errorf("Go builder busy; retry shortly (previous sensor retained)")
	}
	defer goBuildMu.Unlock()
	for _, platform := range []string{"linux", "darwin", "windows"} {
		if c.Platform(platform).Language != "go" || strings.TrimSpace(c.Commands[platform]) == "" {
			continue
		}
		for _, arch := range []string{"amd64", "arm64"} {
			if err := s.buildGoArtifact(ctx, goRequest(c, platform, arch)); err != nil {
				return err
			}
		}
	}
	return nil
}

// errGoSource is a build that failed on the source, which no retry changes.
var errGoSource = errors.New("Go build")

// buildGoArtifact builds r unless it is there. The caller holds goBuildMu.
func (s *Server) buildGoArtifact(ctx context.Context, r sensorbuild.Request) error {
	path := goArtifactPath(sensorbuild.Key(r))
	if _, err := readGoArtifact(filepath.Base(path)); err == nil {
		return nil
	}
	var result sensorbuild.Result
	if err := s.callScriptTools(ctx, "build", r, &result); err != nil {
		return fmt.Errorf("Go build %s/%s unavailable; previous sensor retained: %w", r.OS, r.Arch, err)
	}
	if result.Error != "" {
		return fmt.Errorf("%w: %s", errGoSource, result.Error)
	}
	if len(result.Data) == 0 || len(result.Data) > sensorbuild.MaxArtifact {
		return fmt.Errorf("invalid Go build artifact")
	}
	dir := filepath.Dir(path)
	entries, _ := os.ReadDir(dir)
	var used int64
	for _, entry := range entries {
		if info, e := entry.Info(); e == nil {
			used += info.Size()
		}
	}
	if used+int64(len(result.Data)) > 1<<30 {
		return fmt.Errorf("Go artifact cache exceeds 1 GiB; remove expired revisions before retrying")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".build-")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name) // nothing once renamed
	_, err = f.Write(result.Data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (s *Server) goSensorArtifact(ctx context.Context, c store.CustomSensor, platform, arch string) (*proto.SensorArtifact, error) {
	if arch != "amd64" && arch != "arm64" {
		return nil, fmt.Errorf("unsupported architecture")
	}
	key := sensorbuild.Key(goRequest(c, platform, arch))
	now := time.Now()
	_ = os.Chtimes(goArtifactPath(key), now, now)
	data, err := readGoArtifact(key)
	if err != nil {
		return nil, err
	}
	base, err := s.agentPublicURLOrEmpty(ctx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(base) == "" {
		return nil, fmt.Errorf("agent console URL is not configured")
	}
	tok := s.dlTokens.mint("go:" + key)
	if tok == "" {
		return nil, fmt.Errorf("download token unavailable")
	}
	return &proto.SensorArtifact{OS: platform, Arch: arch, File: proto.PackageFileRef{Name: "sensor.bin", Size: int64(len(data)), SHA256: fmt.Sprintf("%x", sha256.Sum256(data)), URL: strings.TrimRight(base, "/") + "/sensor-artifacts/" + key + "?t=" + tok}}, nil
}
func (s *Server) handleGoSensorArtifact(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	if !goArtifactID.MatchString(key) || !s.dlTokens.valid(r.URL.Query().Get("t"), "go:"+key) {
		http.Error(w, "invalid download token", http.StatusForbidden)
		return
	}
	serveAsDownload(w, r, goArtifactPath(key), "sensor.bin")
}

// Retain active revisions indefinitely and superseded/test artifacts for 30 days.
// Cleanup runs only after a successful save, so failed edits never evict rollout artifacts.
func (s *Server) cleanupGoArtifacts(ctx context.Context) {
	if !goBuildMu.TryLock() {
		return
	}
	defer goBuildMu.Unlock()
	inUse, err := s.goArtifactsInUse(ctx)
	if err != nil {
		return
	}
	active := map[string]bool{}
	for _, r := range inUse {
		active[sensorbuild.Key(r)] = true
	}
	entries, _ := os.ReadDir(filepath.Dir(goArtifactPath("unused")))
	for _, e := range entries {
		if active[e.Name()] || !goArtifactID.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err == nil && time.Since(info.ModTime()) > 30*24*time.Hour {
			_ = os.Remove(goArtifactPath(e.Name()))
		}
	}
}

// goArtifactsInUse is what the custom sensors and every deployment revision
// need, the sensors first.
func (s *Server) goArtifactsInUse(ctx context.Context) ([]sensorbuild.Request, error) {
	defs, err := s.store.ListCustomSensors(ctx)
	if err != nil {
		return nil, err
	}
	revisions, err := s.store.ListDeployRevisions(ctx, "")
	if err != nil {
		return nil, err
	}
	var out []sensorbuild.Request
	seen := map[string]bool{}
	add := func(source, platform string) {
		if strings.TrimSpace(source) == "" {
			return
		}
		for _, arch := range []string{"amd64", "arm64"} {
			r := sensorbuild.Request{Source: source, OS: platform, Arch: arch}
			if key := sensorbuild.Key(r); !seen[key] {
				seen[key] = true
				out = append(out, r)
			}
		}
	}
	for _, c := range defs {
		for _, platform := range []string{"linux", "darwin", "windows"} {
			if c.Platform(platform).Language == "go" {
				add(c.Commands[platform], platform)
			}
		}
	}
	for _, revision := range revisions {
		_ = walkDeployChecks(&revision.Definition, func(check *proto.DeployCheck, os string) error {
			if check.Sensor != nil {
				for platform, definition := range check.Sensor.Definitions {
					if definition.Platform.Language == "go" {
						add(definition.Command, platform)
					}
				}
			}
			return nil
		}, func(script *proto.DeployScript, os string) error {
			if script.Language == "go" {
				add(script.Source, os)
			}
			return nil
		})
	}
	return out, nil
}

// goRebuildRetry spaces the attempts to rebuild while the script tools, which
// start beside the server, do not answer yet. The wait doubles up to
// goRebuildRetryMax: a server can also run without them.
const (
	goRebuildRetry    = time.Minute
	goRebuildRetryMax = time.Hour
)

// rebuildGoArtifactsLoop builds what is in use and not on disk. A backup
// carries the builds only with the package files, and without them a restored
// sensor would report nothing, and a deployment that uses one would fail,
// until somebody saved it again.
func (s *Server) rebuildGoArtifactsLoop(ctx context.Context) {
	for wait := goRebuildRetry; !s.rebuildGoArtifacts(ctx); wait = min(2*wait, goRebuildRetryMax) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// rebuildGoArtifacts reports whether there is nothing left to try.
func (s *Server) rebuildGoArtifacts(ctx context.Context) bool {
	inUse, err := s.goArtifactsInUse(ctx)
	if err != nil {
		s.logger.Warn("looking for missing Go builds failed", "error", err)
		return false
	}
	built := 0
	defer func() {
		if built > 0 {
			s.logger.Info("rebuilt Go sensors and scripts whose builds were missing", "builds", built)
		}
	}()
	for _, r := range inUse {
		if _, err := os.Stat(goArtifactPath(sensorbuild.Key(r))); err == nil {
			continue
		}
		// One at a time, so that a sensor somebody saves meanwhile gets its turn.
		if !goBuildMu.TryLock() {
			return false
		}
		err := s.buildGoArtifact(ctx, r)
		goBuildMu.Unlock()
		switch {
		case errors.Is(err, errGoSource):
			s.logger.Warn("a Go sensor or script in use no longer builds; save it again", "os", r.OS, "arch", r.Arch, "error", err)
		case err != nil:
			s.logger.Warn("rebuilding a missing Go sensor or script failed; trying again", "os", r.OS, "arch", r.Arch, "error", err)
			return false
		default:
			built++
		}
	}
	return true
}

func retainGoRevision(c store.CustomSensor) {
	now := time.Now()
	for _, platform := range []string{"linux", "darwin", "windows"} {
		if c.Platform(platform).Language != "go" {
			continue
		}
		for _, arch := range []string{"amd64", "arm64"} {
			path := goArtifactPath(sensorbuild.Key(goRequest(c, platform, arch)))
			_ = os.Chtimes(path, now, now)
		}
	}
}
