package agent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// systemdCoredumpMessage is the message id systemd-coredump logs a crash under.
const systemdCoredumpMessage = "fc2e22bc6ee647b6b90729ab34a250b1"

func platformStability() stabilitySources {
	return stabilitySources{crashes: linuxCrashes, restarts: linuxRestarts, bootTime: systemBootTime, logFromBoot: true,
		bootID: func() string {
			b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
			return strings.TrimSpace(string(b))
		}}
}

func inAnyContainer() bool {
	if inLXC || inHAOSAddon() {
		return true
	}
	for _, p := range []string{"/run/systemd/container", "/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

func journalKept() bool {
	for _, dir := range []string{"/var/log/journal", "/run/log/journal"} {
		if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
			return true
		}
	}
	return false
}

// linuxCrashes counts what systemd-coredump recorded, or on a host without
// it the kernel's own lines about programs it killed.
func linuxCrashes(ctx context.Context, from, to time.Time, _ map[string]int64) (stabilityReading, error) {
	var r stabilityReading
	switch {
	case inAnyContainer():
		return r, errors.New("this is a container: the kernel reports its crashes to the host")
	case os.Geteuid() != 0:
		return r, errors.New("reading other programs' crashes needs root")
	case !journalKept():
		return r, errors.New("there is no systemd journal to read")
	}
	if _, err := exec.LookPath("journalctl"); err != nil {
		return r, errors.New("there is no systemd journal to read")
	}
	field, match := "MESSAGE", "_TRANSPORT=kernel"
	pattern, _ := os.ReadFile("/proc/sys/kernel/core_pattern")
	dumps := strings.HasPrefix(string(pattern), "|") && strings.Contains(string(pattern), "systemd-coredump")
	if dumps {
		r.Source = "systemd-coredump"
		field, match = "COREDUMP_COMM", "MESSAGE_ID="+systemdCoredumpMessage
	} else {
		if on, _ := os.ReadFile("/proc/sys/debug/exception-trace"); strings.TrimSpace(string(on)) != "1" {
			return r, errors.New("systemd-coredump is not in use and the kernel does not log crashes (debug.exception-trace is off)")
		}
		r.Source = "kernel log (memory and instruction faults only: without systemd-coredump, programs that abort are not seen)"
	}
	capped, err := boundedLines(ctx, func(line []byte) {
		at, v, ok := journalEntry(line, field)
		if !ok || !at.After(from) || at.After(to) {
			return
		}
		if !dumps {
			if v, ok = kernelCrashName(v); !ok {
				return
			}
		}
		if len(r.Events) >= stabilityMaxEvents {
			r.Capped = true
			return
		}
		r.Events = append(r.Events, stabilityEvent{at, v})
	}, "journalctl", "-q", "--no-pager", "-o", "json", "--output-fields="+field,
		fmt.Sprintf("--since=@%d", from.Unix()), fmt.Sprintf("--until=@%d", to.Unix()+1), match)
	if err != nil {
		return r, fmt.Errorf("read the journal: %w", err)
	}
	r.Capped = r.Capped || capped
	return r, nil
}

func linuxRestarts(ctx context.Context, _, _ time.Time) (stabilityReading, error) {
	r := stabilityReading{Source: "systemd (NRestarts)"}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return r, errors.New("services are not run by systemd here")
	}
	out, err := exec.CommandContext(ctx, "systemctl", "show", "--all", "--type=service", "--property=Id,NRestarts", "*").Output()
	if err != nil {
		return r, fmt.Errorf("ask systemd: %w", err)
	}
	var ok bool
	if r.Counters, ok = parseNRestarts(string(out)); !ok {
		return r, errors.New("this version of systemd does not count restarts")
	}
	return r, nil
}
