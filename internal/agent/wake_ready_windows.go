//go:build windows

package agent

import (
	"context"
	"os/exec"
	"time"
)

var wakeReadyLast wakeReadyCache

func wakeReadiness(ctx context.Context) map[string]string {
	return wakeReadyLast.get(ctx, func(ctx context.Context) (map[string]string, error) {
		// Inside the sensor's own 30 seconds: the interfaces are still
		// reported when WMI does not answer.
		ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, powershellPath(), "-NoProfile", "-NonInteractive", "-Command", winWakeReadyScript).Output()
		if err != nil {
			return nil, err
		}
		return parseWinWakeReady(string(out))
	})
}
