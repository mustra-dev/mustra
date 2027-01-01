//go:build linux

package agent

import (
	"context"
	"os"
	"os/user"
	"strconv"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Linux is the straightforward case: root is genuinely the top, with no
// TCC-style layer above it and no present-but-disabled privileges to
// enable. The one thing worth measuring is whether the agent is actually
// running as root — and, in a container, whether its capability set has
// been trimmed, which is invisible from the uid alone.
func collectPrivileges(ctx context.Context) (proto.PrivilegeInfo, error) {
	info := proto.PrivilegeInfo{
		UID:      os.Geteuid(),
		Elevated: os.Geteuid() == 0,
		Service:  linuxServiceManager(),
	}
	if u, err := user.Current(); err == nil {
		info.Account = u.Username
	}
	info.CapEffective = effectiveCaps()

	if !info.Elevated {
		info.Limitations = append(info.Limitations,
			"the agent is not running as root, so it cannot install packages or manage services")
		info.Remedy = append(info.Remedy,
			"reinstall with sudo; the installer registers a service that runs as root")
	} else if capsTrimmed(info.CapEffective, lastCap()) {
		// A trimmed capability set is normal and often deliberate inside a
		// container, so this is reported rather than treated as a failure —
		// it explains why an otherwise-root agent gets EPERM.
		info.Limitations = append(info.Limitations,
			"running as root but with a reduced capability set (likely an unprivileged container)")
		info.Remedy = append(info.Remedy,
			"expected inside an unprivileged LXC or a hardened container; grant the needed capabilities if an action fails")
	}

	info.FullRights = len(info.Limitations) == 0
	return info, nil
}

func linuxServiceManager() string {
	switch {
	case hasSystemd():
		return "systemd"
	case fileExists(openrcScript):
		return "openrc"
	}
	return ""
}

// lastCap is the highest capability this kernel knows. It is 36 on RHEL 7,
// 37 to 40 on RHEL 8 depending on the update, and 40 since Linux 5.9, so what
// "every capability" looks like depends on the kernel.
func lastCap() int {
	data, err := os.ReadFile("/proc/sys/kernel/cap_last_cap")
	if err != nil {
		return -1
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil {
		return -1
	}
	return n
}

// capsTrimmed reports whether a capability mask lacks one of the kernel's
// newer capabilities, from number 32 up. Those are what container runtimes
// leave out; a host's own root has them all.
func capsTrimmed(mask string, last int) bool {
	caps, err := strconv.ParseUint(mask, 16, 64)
	if err != nil || last < 32 || last > 62 {
		return false
	}
	newer := uint64(1)<<(last+1) - uint64(1)<<32
	return caps&newer != newer
}

// effectiveCaps reads CapEff from /proc/self/status — the effective
// capability mask, as a hex string.
func effectiveCaps() string {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, "CapEff:"); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}
