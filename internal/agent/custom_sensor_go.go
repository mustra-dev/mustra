package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

var sensorCacheMu sync.Mutex

// Copy verified bytes into the private execution directory, so cache eviction
// cannot race a running executable (including Windows file locking).
func stageGoSensor(ctx context.Context, a *proto.SensorArtifact, dst string) error {
	if a == nil || a.OS != runtime.GOOS || a.Arch != runtime.GOARCH {
		return fmt.Errorf("missing or incompatible Go sensor artifact")
	}
	data, err := cachedDownload(ctx, "go-sensors", a.File, proto.MaxSensorArtifactBytes, 128<<20)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0700)
}

// agentCacheDir is where downloads are kept. systemd and launchd start the
// agent without HOME, which os.UserCacheDir needs, so a service uses the
// system's own cache folder.
func agentCacheDir() (string, error) {
	dir, err := os.UserCacheDir()
	if err == nil {
		return dir, nil
	}
	switch runtime.GOOS {
	case "windows":
		return "", err
	case "darwin":
		return "/Library/Caches", nil
	}
	return "/var/cache", nil
}

// privateCacheDir makes the folders below cache, each of them ours. Every
// account can write into macOS's /Library/Caches, and a link or folder planted
// there would have the agent replace and delete files wherever it leads.
func privateCacheDir(cache string, names ...string) (string, error) {
	if err := os.MkdirAll(cache, 0700); err != nil {
		return "", err
	}
	dir := cache
	for _, name := range names {
		dir = filepath.Join(dir, name)
		if fi, err := os.Lstat(dir); err == nil {
			if fi.IsDir() && onlyOurs(fi) {
				continue
			}
			if err := os.RemoveAll(dir); err != nil { // the link itself, not what it leads to
				return "", err
			}
		}
		// Not MkdirAll, which takes what is there.
		if err := os.Mkdir(dir, 0700); err != nil {
			return "", err
		}
	}
	return dir, nil
}

// cachedDownload is a file the server named by checksum: from this kind's
// cache, or downloaded into it. The cache keeps recent files, up to budget.
func cachedDownload(ctx context.Context, kind string, file proto.PackageFileRef, maxBytes, budget int64) ([]byte, error) {
	hash, err := hex.DecodeString(file.SHA256)
	if err != nil || len(hash) != sha256.Size || file.Size <= 0 || file.Size > maxBytes {
		return nil, fmt.Errorf("invalid file metadata")
	}
	sensorCacheMu.Lock()
	defer sensorCacheMu.Unlock()
	root, err := agentCacheDir()
	if err != nil {
		return nil, err
	}
	if root, err = privateCacheDir(root, "mustra", kind); err != nil {
		return nil, err
	}
	path := filepath.Join(root, strings.ToLower(file.SHA256))
	data, err := readSensorCache(path, file.Size)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != strings.ToLower(file.SHA256) {
		req, err := http.NewRequestWithContext(ctx, "GET", file.URL, nil)
		if err != nil {
			return nil, err
		}
		client := http.Client{Timeout: 60 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Do(req)
		if err != nil {
			// The address carries the download's token; the reason does not.
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return nil, err
		}
		data, err = io.ReadAll(io.LimitReader(resp.Body, file.Size+1))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != 200 || int64(len(data)) != file.Size || fmt.Sprintf("%x", sha256.Sum256(data)) != strings.ToLower(file.SHA256) {
			return nil, fmt.Errorf("download failed checksum or size verification")
		}
		f, err := os.CreateTemp(root, ".download-")
		if err != nil {
			return nil, err
		}
		name := f.Name()
		_, err = f.Write(data)
		ce := f.Close()
		if err == nil {
			err = ce
		}
		if err == nil {
			_ = os.Remove(path)
			err = os.Rename(name, path)
		}
		os.Remove(name)
		if err != nil {
			return nil, err
		}
	}
	now := time.Now()
	_ = os.Chtimes(path, now, now)
	// Keep recent revisions for rollback, with a fixed disk budget.
	entries, _ := os.ReadDir(root)
	infos := []os.FileInfo{}
	var total int64
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if i, err := e.Info(); err == nil {
			infos = append(infos, i)
			total += i.Size()
		}
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].ModTime().Before(infos[j].ModTime()) })
	for _, i := range infos {
		if total <= budget {
			break
		}
		if filepath.Join(root, i.Name()) != path {
			if os.Remove(filepath.Join(root, i.Name())) == nil {
				total -= i.Size()
			}
		}
	}
	return data, nil
}

func readSensorCache(path string, size int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, size+1))
	if err == nil && int64(len(b)) != size {
		err = fmt.Errorf("cache size mismatch")
	}
	return b, err
}
