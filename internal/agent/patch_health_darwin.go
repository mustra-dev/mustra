//go:build darwin

package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

const launchctlTimeout = 30 * time.Second

// sampleUnits reads the system's launchd daemons.
func sampleUnits(ctx context.Context) (map[string]unitState, error) {
	if os.Geteuid() != 0 {
		// launchctl lists the caller's own domain, and without the daemons
		// there would be nothing to hold the job to.
		return nil, errors.New("the agent does not run as root, so launchd does not list the system's daemons")
	}
	cctx, cancel := context.WithTimeout(ctx, launchctlTimeout)
	defer cancel()
	out, err := exec.CommandContext(cctx, "/bin/launchctl", "list").Output()
	if err != nil {
		if cctx.Err() != nil {
			return nil, fmt.Errorf("launchctl did not answer within %s", launchctlTimeout)
		}
		return nil, fmt.Errorf("launchctl list: %w", err)
	}
	units, err := parseLaunchctlList(string(out))
	if err != nil {
		return nil, err
	}
	jobs, apple, err := launchdJobs("/Library/LaunchDaemons", "/System/Library/LaunchDaemons", units)
	if err != nil {
		return nil, err
	}
	markLaunchdUnits(units, jobs, apple)
	return units, nil
}
