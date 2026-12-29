//go:build darwin

package agent

import (
	"context"
	"os/exec"
	"time"
)

var wakeReadyLast wakeReadyCache

func wakeReadiness(ctx context.Context) map[string]string {
	return wakeReadyLast.get(ctx, func(ctx context.Context) (map[string]string, error) {
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		ports, err := exec.CommandContext(ctx, "/usr/sbin/networksetup", "-listallhardwareports").Output()
		if err != nil {
			return nil, err
		}
		// An error leaves the output empty, which reads as unknown.
		settings, _ := exec.CommandContext(ctx, "/usr/bin/pmset", "-g", "custom").Output()
		state := parsePmsetWomp(string(settings))
		ready := map[string]string{}
		for _, dev := range parseHardwarePorts(string(ports)) {
			ready[dev] = state
		}
		return ready, nil
	})
}
