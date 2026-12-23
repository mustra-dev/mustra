//go:build !linux && !darwin && !windows

package agent

import "strings"

func sbomDefaultRoots() []string { return []string{"/usr/local", "/opt", "/srv", "/home", "/root"} }

func sbomDefaultExcludes() []string { return []string{"/home/*/.cache", "/root/.cache"} }

func sbomManagedBy(p string) string {
	if strings.HasPrefix(p, "/usr/") && !strings.HasPrefix(p, "/usr/local/") {
		return "os"
	}
	return ""
}

func sbomMountFilter() func(string) bool { return nil }

func lowerSBOMThreadPriority() {}
