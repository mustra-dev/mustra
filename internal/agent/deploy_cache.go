package agent

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
)

func verifyCachedFile(path, want string) bool {
	f, e := os.Open(path)
	if e != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	_, e = io.Copy(h, f)
	return e == nil && strings.EqualFold(fmt.Sprintf("%x", h.Sum(nil)), want)
}

// dropPartDownloads removes what a restart of the agent in the middle of a
// download left: up to 2 GB each, that nothing would ever use. Deployments run
// one at a time, so none of them is being written.
func dropPartDownloads(dir string) {
	left, _ := filepath.Glob(filepath.Join(dir, ".download-*"))
	for _, f := range left {
		_ = os.Remove(f)
	}
}

func diskFull(err error) bool {
	if errors.Is(err, syscall.ENOSPC) {
		return true
	}
	var no syscall.Errno
	// ERROR_HANDLE_DISK_FULL and ERROR_DISK_FULL
	return runtime.GOOS == "windows" && errors.As(err, &no) && (no == 39 || no == 112)
}

func pruneDeployCache(dir string, limit int64) {
	entries, e := os.ReadDir(dir)
	if e != nil {
		return
	}
	var files []os.FileInfo
	var used int64
	for _, entry := range entries {
		if len(entry.Name()) != 64 {
			continue
		}
		st, e := entry.Info()
		if e != nil {
			continue
		}
		files = append(files, st)
		used += st.Size()
	}
	sort.Slice(files, func(i, j int) bool { return files[i].ModTime().Before(files[j].ModTime()) })
	for _, f := range files {
		if used <= limit {
			break
		}
		if os.Remove(filepath.Join(dir, f.Name())) == nil {
			used -= f.Size()
		}
	}
}
