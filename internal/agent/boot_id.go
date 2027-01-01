package agent

import (
	"context"
	"os"
	"runtime"
	"strings"

	"github.com/shirou/gopsutil/v4/host"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// The boot time is worked out from the clock on every platform, so setting a
// clock that was hours off moves it, and that looks like a restart. What the
// system names each of its boots does not move.

// hostBootID names the current boot, or is empty where that is not known.
var hostBootID = func() string { // replaced by tests
	id := platformStability().bootID()
	if id == "" || runtime.GOOS != "linux" || inHAOSAddon() {
		return id
	}
	// A container shares the ID of its host and restarts without it, with a
	// new first process.
	stat, _ := os.ReadFile("/proc/1/stat")
	started := processStartTicks(string(stat))
	if started == "" {
		return ""
	}
	return id + "/" + started
}

// processStartTicks is field 22 of /proc/PID/stat: when the process started,
// counted from the boot of the kernel. The name before it may hold anything.
func processStartTicks(stat string) string {
	f := strings.Fields(stat[strings.LastIndexByte(stat, ')')+1:])
	if len(f) < 20 {
		return ""
	}
	return f[19]
}

// hostUptime is counted by the system, not read from the clock.
var hostUptime = host.UptimeWithContext // replaced by tests

// thisProcess tells the running agent from the one before it. No process
// outlives a restart of the endpoint.
var thisProcess = idgen.New("proc-")

// bootMark is a moment in one boot, for telling later whether the endpoint
// has restarted since.
type bootMark struct {
	BootID  string `json:"boot_id,omitempty"`
	Process string `json:"process,omitempty"`
	Uptime  uint64 `json:"uptime,omitempty"`
}

func markBoot(ctx context.Context) bootMark {
	up, _ := hostUptime(ctx)
	return bootMark{BootID: hostBootID(), Process: thisProcess, Uptime: up}
}

// restartedSince says whether the endpoint has restarted since m. Where the
// system does not say, as on Windows, or m is from an older agent, byClock
// decides.
func (m bootMark) restartedSince(ctx context.Context, byClock bool) bool {
	if m.Process == thisProcess {
		return false
	}
	if id := hostBootID(); id != "" && m.BootID != "" {
		return id != m.BootID
	}
	if up, err := hostUptime(ctx); err == nil && up < m.Uptime {
		return true
	}
	return byClock
}
