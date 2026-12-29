package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
	"howett.net/plist"
)

const (
	systemReports  = "/Library/Logs/DiagnosticReports"
	launchdMaxJobs = 64
)

func platformStability() stabilitySources {
	return stabilitySources{crashes: darwinCrashes, restarts: darwinRestarts, bootTime: systemBootTime,
		bootID: func() string {
			id, _ := unix.Sysctl("kern.bootsessionuuid")
			return id
		}}
}

func darwinCrashes(_ context.Context, _, to time.Time, seen map[string]int64) (stabilityReading, error) {
	r := stabilityReading{Source: "crash reports in DiagnosticReports"}
	if _, err := os.ReadDir(systemReports); err != nil {
		return r, fmt.Errorf("read the crash reports: %w", err)
	}
	dirs := []string{systemReports, filepath.Join(systemReports, "Retired")}
	users, _ := filepath.Glob("/Users/*" + systemReports)
	for _, u := range users[:min(len(users), 64)] {
		dirs = append(dirs, u, filepath.Join(u, "Retired"))
	}
	r.Events, r.Capped = newReports(dirs, to, seen)
	return r, nil
}

// darwinRestarts asks launchd how often it has run each daemon that it keeps
// alive. It says so only one job at a time, so Apple's own few hundred are
// left out.
func darwinRestarts(ctx context.Context, _, _ time.Time) (stabilityReading, error) {
	r := stabilityReading{Source: "launchd (daemons in /Library/LaunchDaemons that it keeps running)", Counters: map[string]uint64{}}
	files, err := filepath.Glob("/Library/LaunchDaemons/*.plist")
	if err != nil {
		return r, err
	}
	asked, answered := 0, 0
	for _, f := range files {
		label, ok := keptAlive(f)
		if !ok {
			continue
		}
		if asked++; asked > launchdMaxJobs {
			r.Capped = true
			break
		}
		out, err := exec.CommandContext(ctx, "launchctl", "print", "system/"+label).Output()
		if err != nil {
			continue // not loaded
		}
		if n, ok := launchdRestarts(string(out)); ok {
			answered++
			if n > 0 {
				r.Counters[label] = n
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	if answered == 0 {
		return r, errors.New("launchd keeps no daemon from /Library/LaunchDaemons running, or does not say how often it ran one")
	}
	return r, nil
}

func keptAlive(path string) (label string, ok bool) {
	fi, err := os.Stat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return "", false
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	var job struct {
		Label     string `plist:"Label"`
		KeepAlive any    `plist:"KeepAlive"`
	}
	if _, err := plist.Unmarshal(raw, &job); err != nil || job.Label == "" {
		return "", false
	}
	// A dictionary keeps it alive under conditions, which counts as well.
	always, isBool := job.KeepAlive.(bool)
	return job.Label, always || !isBool && job.KeepAlive != nil
}
