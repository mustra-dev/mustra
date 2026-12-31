package agent

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// execDirFallback is where programs are staged when the temporary folder
// does not let them run. A variable for the tests.
var execDirFallback = "/var/cache"

// execTempDir makes a new private folder whose programs can run. Hardening
// guides have /tmp mounted noexec, and Go sensors, Go scripts and installers
// staged there then failed with "permission denied".
func execTempDir(prefix string) (string, error) {
	dir, err := os.MkdirTemp("", prefix)
	if err != nil || !mountedNoExec(dir) {
		return dir, err
	}
	other, err := os.MkdirTemp(execDirFallback, prefix)
	if err != nil {
		return dir, nil // scripts still run from it: a shell only reads them
	}
	if mountedNoExec(other) {
		_ = os.Remove(other)
		return dir, nil
	}
	_ = os.Remove(dir)
	dropOldExecDirs(prefix)
	return other, nil
}

// dropOldExecDirs removes what an agent that was killed left behind: unlike
// the temporary folder, nothing else cleans up here. A deployment's folder is
// kept for as long as a deployment may last.
func dropOldExecDirs(prefix string) {
	entries, err := os.ReadDir(execDirFallback)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), prefix) {
			continue
		}
		if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > 30*24*time.Hour {
			_ = os.RemoveAll(filepath.Join(execDirFallback, e.Name()))
		}
	}
}
