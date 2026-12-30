//go:build darwin

package agent

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// macOS: logons from `last`, which is cheap and needs no entitlement; the
// unified log would be richer but `log show` costs seconds per call. No
// registry; DNS would need a packet tap.
func startRecorderPlatform(ctx context.Context, r *recorder) {
	r.setSource("logon", "last")
	go r.lastLogons(ctx)
}

func (r *recorder) lastLogons(ctx context.Context) {
	known := map[string]bool{}
	first := true
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	for {
		cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
		out, err := exec.CommandContext(cctx, "last", "-20").Output()
		cancel()
		if err == nil {
			for _, line := range strings.Split(string(out), "\n") {
				session, ev, ok := logonFromLast(line)
				if !ok || known[session] {
					continue
				}
				known[session] = true
				if !first {
					r.emit(ev)
				}
			}
			first = false
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
