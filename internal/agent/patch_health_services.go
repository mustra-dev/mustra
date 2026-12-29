package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"howett.net/plist"
)

// Which services a patch job is held to on Windows and macOS, as decisions
// on what the service manager said; the per-OS files only ask it. Like a
// static systemd unit, a service that something other than the start of the
// machine brings up comes and goes on its own and is not watched.

// winService is one Win32 service as the Service Control Manager has it.
type winService struct {
	Name      string
	Type      uint32
	State     uint32
	ExitCode  uint32
	PID       uint32
	StartType uint32
	Delayed   bool
	Triggers  bool
	Path      string
	// Unread: its configuration could not be read, so whether it is
	// expected to run is not known.
	Unread bool
}

const (
	// SERVICE_USER_SERVICE and SERVICE_USERSERVICE_INSTANCE: a user's copy
	// of a service, named for their sign-in, which ends with it.
	winPerUserService = 0x40 | 0x80
	winStartAutomatic = 2
	// ERROR_SERVICE_NEVER_STARTED is a stopped service's exit code since
	// boot, not a failure.
	winServiceNeverStarted = 1077
)

func (s winService) unit() unitState {
	u := unitState{Load: "loaded", PID: s.PID}
	// The Windows Modules Installer is set to automatic while updates are
	// pending, by the updates themselves, and stops once they are done.
	expected := !s.Unread && s.StartType == winStartAutomatic && !s.Delayed && !s.Triggers &&
		s.Type&winPerUserService == 0 && !strings.EqualFold(s.Name, "TrustedInstaller")
	if expected {
		u.File = "enabled"
	}
	// A service hosted by svchost is Windows' own; a feature update may
	// drop one for good.
	u.OS = strings.Contains(strings.ToLower(s.Path), `\svchost.exe`)
	switch s.State {
	case 1:
		u.Active = "stopped"
		if s.ExitCode != 0 && s.ExitCode != winServiceNeverStarted {
			u.Sub = "exit code " + strconv.FormatUint(uint64(s.ExitCode), 10)
			if expected {
				u.Active = "failed"
			}
		}
	case 2:
		u.Active = "starting"
	case 3:
		u.Active = "stopping"
	case 4:
		u.Active = "running"
	default:
		u.Active = "paused"
	}
	return u
}

// launchdJob is the part of a launchd property list that says when a daemon
// is meant to run.
type launchdJob struct {
	Label     string `plist:"Label"`
	RunAtLoad bool   `plist:"RunAtLoad"`
	// KeepAlive is true, false, or a dictionary of conditions.
	KeepAlive             any      `plist:"KeepAlive"`
	StartInterval         int      `plist:"StartInterval"`
	StartCalendarInterval any      `plist:"StartCalendarInterval"`
	WatchPaths            []string `plist:"WatchPaths"`
	QueueDirectories      []string `plist:"QueueDirectories"`
	StartOnMount          bool     `plist:"StartOnMount"`
}

func parseLaunchdJob(raw []byte) (launchdJob, error) {
	var j launchdJob
	if _, err := plist.Unmarshal(raw, &j); err != nil {
		return j, err
	}
	if j.Label == "" {
		return j, errors.New("no Label")
	}
	return j, nil
}

// expected: launchd keeps it running whatever happens, or, for daemons that
// are not part of macOS, starts it at boot and nothing makes it periodic.
// Apple's own that only start at boot often exit when idle.
func (j launchdJob) expected(apple bool) bool {
	if keep, _ := j.KeepAlive.(bool); keep {
		return true
	}
	return !apple && j.RunAtLoad && j.StartInterval == 0 && j.StartCalendarInterval == nil &&
		len(j.WatchPaths) == 0 && len(j.QueueDirectories) == 0 && !j.StartOnMount
}

// parseLaunchctlList reads `launchctl list`, "PID Status Label" with "-" for
// a job that is not running, whose Status is then its last exit code, or the
// signal that ended it as a negative number.
func parseLaunchctlList(out string) (map[string]unitState, error) {
	units := map[string]unitState{}
	for i, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if i == 0 || len(f) < 3 {
			continue
		}
		u := unitState{Load: "loaded", Active: "stopped"}
		if pid, err := strconv.ParseUint(f[0], 10, 32); err == nil {
			u.Active, u.PID = "running", uint32(pid)
		} else if code, err := strconv.Atoi(f[1]); err == nil && code != 0 {
			u.Active, u.Sub = "failed", fmt.Sprintf("exit code %d", code)
			if code < 0 {
				u.Sub = fmt.Sprintf("signal %d", -code)
			}
		}
		units[strings.Join(f[2:], " ")] = u
	}
	if len(units) == 0 {
		return nil, errors.New("launchctl listed no services")
	}
	return units, nil
}

// launchdJobs reads the property lists of the daemons in units: those
// installed on the Mac, and Apple's, which are named for their label and
// only read when running, because there are hundreds. A file that cannot be
// read leaves its daemon out of the watch; a directory that cannot, the check.
func launchdJobs(installed, system string, units map[string]unitState) (jobs map[string]launchdJob, apple map[string]bool, err error) {
	jobs, apple = map[string]launchdJob{}, map[string]bool{}
	files, err := os.ReadDir(installed)
	if err != nil {
		return nil, nil, fmt.Errorf("listing the installed daemons: %w", err)
	}
	read := func(path string) (launchdJob, bool) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return launchdJob{}, false
		}
		j, err := parseLaunchdJob(raw)
		return j, err == nil
	}
	for _, f := range files {
		if filepath.Ext(f.Name()) != ".plist" {
			continue
		}
		if j, ok := read(filepath.Join(installed, f.Name())); ok {
			jobs[j.Label] = j
		}
	}
	for label, u := range units {
		if _, ok := jobs[label]; ok || !u.running() || strings.ContainsRune(label, '/') {
			continue
		}
		if j, ok := read(filepath.Join(system, label+".plist")); ok && j.Label == label {
			jobs[label], apple[label] = j, true
		}
	}
	return jobs, apple, nil
}

// markLaunchdUnits notes which units are expected to run and which are part
// of macOS. A stopped daemon nobody expects to run did not fail.
func markLaunchdUnits(units map[string]unitState, jobs map[string]launchdJob, apple map[string]bool) {
	for label, u := range units {
		u.OS = apple[label]
		if j, ok := jobs[label]; ok && j.expected(u.OS) {
			u.File = "enabled"
		} else if u.Active == "failed" {
			u.Active = "stopped"
		}
		units[label] = u
	}
}

// countRestarts adds the restarts a service manager does not count: a
// service whose process changed between two samples was restarted. Systemd
// reports its own count and no process, so its numbers pass through.
func countRestarts(sample unitSampler) unitSampler {
	pids, restarts := map[string]uint32{}, map[string]int{}
	return func(ctx context.Context) (map[string]unitState, error) {
		units, err := sample(ctx)
		for name, u := range units {
			if u.PID == 0 {
				if n := restarts[name]; n > 0 {
					u.Restarts = n
					units[name] = u
				}
				continue
			}
			if old, ok := pids[name]; ok && old != u.PID {
				restarts[name]++
			}
			pids[name] = u.PID
			u.Restarts = restarts[name]
			units[name] = u
		}
		return units, err
	}
}
