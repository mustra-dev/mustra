//go:build unix

package agent

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

// macOS's /Library/Caches is open to every account. What is planted there
// must not decide where the agent deletes and replaces files.
func TestACachePlantedByAnotherIsNotUsed(t *testing.T) {
	body := []byte("sensor")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
	defer srv.Close()
	ref := proto.PackageFileRef{Name: "x", URL: srv.URL, Size: int64(len(body)), SHA256: fmt.Sprintf("%x", sha256.Sum256(body))}

	for name, plant := range map[string]func(cache, victim string) error{
		"a link for the kind": func(cache, victim string) error {
			if err := os.Mkdir(filepath.Join(cache, "mustra"), 0o700); err != nil {
				return err
			}
			return os.Symlink(victim, filepath.Join(cache, "mustra", "test"))
		},
		"a link for the whole folder": func(cache, victim string) error {
			return os.Symlink(filepath.Dir(victim), filepath.Join(cache, "mustra"))
		},
		"a folder others write to": func(cache, victim string) error {
			if err := os.Mkdir(filepath.Join(cache, "mustra"), 0o700); err != nil {
				return err
			}
			if err := os.Chmod(filepath.Join(cache, "mustra"), 0o777); err != nil {
				return err
			}
			return os.Symlink(victim, filepath.Join(cache, "mustra", "test"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("XDG_CACHE_HOME", filepath.Join(home, "cache"))
			cache, err := os.UserCacheDir()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(cache, 0o700); err != nil {
				t.Fatal(err)
			}
			victim := filepath.Join(home, "victim", "test")
			if err := os.MkdirAll(victim, 0o755); err != nil {
				t.Fatal(err)
			}
			kept := filepath.Join(victim, "kept")
			if err := os.WriteFile(kept, []byte(strings.Repeat("k", 100)), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := plant(cache, victim); err != nil {
				t.Fatal(err)
			}
			for range 2 { // downloaded, then from the cache
				got, err := cachedDownload(context.Background(), "test", ref, 1000, 10)
				if err != nil || string(got) != string(body) {
					t.Fatalf("%q, %v", got, err)
				}
			}
			if _, err := os.Stat(kept); err != nil {
				t.Errorf("a file elsewhere was deleted: %v", err)
			}
			if e, _ := os.ReadDir(victim); len(e) != 1 {
				t.Errorf("%d files where the link leads, want the one that was there", len(e))
			}
			fi, err := os.Lstat(filepath.Join(cache, "mustra", "test"))
			if err != nil || !fi.IsDir() || !onlyOurs(fi) {
				t.Errorf("the cache is %v, %v", fi, err)
			}
		})
	}
}
