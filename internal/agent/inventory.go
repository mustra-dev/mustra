package agent

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/load"
	"github.com/shirou/gopsutil/v4/mem"
	"github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/sensors"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Inventory sensors beyond the original four. Everything here comes from
// gopsutil, which is already a dependency and already cross-platform — no
// per-OS shelling out, unlike services/installed apps/patches.
//
// These are modeled as sensors rather than facts on purpose: a sensor is
// JSONB, so adding a property later costs nothing, while a new fact would
// mean a column and a migration every time.

const bytesPerGB = 1024 * 1024 * 1024
const bytesPerMB = 1024 * 1024

// collectDisks lists mounted filesystems and how full they are. Pseudo
// filesystems (tmpfs, proc, cgroup, overlay layers) are skipped: they'd
// bury the real volumes, which are what anyone is actually asking about.
func collectDisks(ctx context.Context) ([]proto.DiskInfo, error) {
	// In the HAOS add-on the only mounts are the container's own; the
	// host's data disk is known only to the Supervisor.
	if inHAOSAddon() {
		if d := haosDataDisk(ctx); d != nil {
			return []proto.DiskInfo{*d}, nil
		}
	}
	partitions, err := disk.PartitionsWithContext(ctx, false)
	if err != nil {
		return nil, fmt.Errorf("list partitions: %w", err)
	}
	skipFS := map[string]bool{
		"tmpfs": true, "devtmpfs": true, "proc": true, "sysfs": true, "cgroup": true,
		"cgroup2": true, "devpts": true, "squashfs": true, "overlay": true, "autofs": true,
		"debugfs": true, "tracefs": true, "fusectl": true, "configfs": true, "securityfs": true,
		"pstore": true, "bpf": true, "hugetlbfs": true, "mqueue": true, "ramfs": true,
	}
	var out []proto.DiskInfo
	for _, p := range partitions {
		if skipFS[strings.ToLower(p.Fstype)] {
			continue
		}
		usage, err := disk.UsageWithContext(ctx, p.Mountpoint)
		if err != nil || usage == nil || usage.Total == 0 {
			continue // an unreadable or empty mount isn't worth reporting
		}
		out = append(out, proto.DiskInfo{
			Device:      p.Device,
			Mountpoint:  p.Mountpoint,
			FSType:      p.Fstype,
			TotalGB:     round2(float64(usage.Total) / bytesPerGB),
			FreeGB:      round2(float64(usage.Free) / bytesPerGB),
			UsedGB:      round2(float64(usage.Used) / bytesPerGB),
			UsedPercent: round2(usage.UsedPercent),
		})
	}
	return out, nil
}

// collectNetworkInterfaces lists interfaces with their addresses. Loopback
// is included — "does this box have an unexpected interface" is a real
// question, and filtering it out would hide the answer.
func collectNetworkInterfaces(ctx context.Context) ([]proto.NetworkInterfaceInfo, error) {
	ifaces, err := net.InterfacesWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("list interfaces: %w", err)
	}
	out := make([]proto.NetworkInterfaceInfo, 0, len(ifaces))
	multicast := map[string]bool{}
	for _, i := range ifaces {
		addrs := make([]string, 0, len(i.Addrs))
		for _, a := range i.Addrs {
			addrs = append(addrs, a.Addr)
		}
		up := false
		for _, f := range i.Flags {
			switch strings.ToLower(f) {
			case "up":
				up = true
			case "multicast":
				multicast[i.Name] = true
			}
		}
		out = append(out, proto.NetworkInterfaceInfo{
			Name: i.Name, MAC: i.HardwareAddr, Addresses: addrs, MTU: i.MTU, Up: up,
		})
	}
	addOnLink(out, func() []linkPrefix { return onLinkPrefixes(ctx) })
	addWakeInfo(out, wakeReadiness(ctx), multicast)
	addGateways(ctx, out)
	return out, nil
}

// collectLoggedInUsers reports active login sessions — who is on this box
// right now, which is the question behind most "why did this change" moments.
func collectLoggedInUsers(ctx context.Context) ([]proto.LoggedInUser, error) {
	if runtime.GOOS == "windows" {
		// gopsutil has no Windows implementation, so Windows endpoints
		// reported nobody signed in, ever. quser lists the sessions.
		out, err := exec.CommandContext(ctx, "quser").Output() // exits 1 when nobody is signed in
		if errors.Is(err, exec.ErrNotFound) {
			// Not every edition of Windows has quser; without it nobody
			// seemed to be signed in, ever.
			return windowsSessions()
		}
		return parseQuser(consoleText(out), time.Local), nil
	}
	users, err := host.UsersWithContext(ctx)
	if err != nil {
		// Not every platform/container can answer this (no utmp, for
		// instance). An empty list is the honest result, not an error that
		// would mark the whole sensor as failing forever.
		return []proto.LoggedInUser{}, nil
	}
	out := make([]proto.LoggedInUser, 0, len(users))
	for _, u := range users {
		started := ""
		if u.Started > 0 {
			started = time.Unix(int64(u.Started), 0).UTC().Format(time.RFC3339)
		}
		out = append(out, proto.LoggedInUser{
			User: u.User, Terminal: u.Terminal, Host: u.Host, Started: started,
		})
	}
	return out, nil
}

// collectHardware gathers the machine's fixed characteristics plus a few
// live gauges. Every field is best-effort: a missing piece leaves its zero
// value rather than failing the whole snapshot, since these come from a
// dozen independent sources and any one of them can be unavailable in a
// container or on a locked-down host.
func collectHardware(ctx context.Context) ([]proto.HardwareInfo, error) {
	var h proto.HardwareInfo

	if info, err := host.InfoWithContext(ctx); err == nil && info != nil {
		h.HostID = info.HostID
		h.OSFamily = info.PlatformFamily
		if inHAOSAddon() {
			h.OSFamily = platformHAOS
		}
		h.KernelArch = info.KernelArch
		h.VirtualizationSystem = info.VirtualizationSystem
		h.VirtualizationRole = info.VirtualizationRole
		h.UptimeHours = round2(float64(info.Uptime) / 3600)
		if info.BootTime > 0 {
			h.BootTime = time.Unix(int64(info.BootTime), 0).UTC().Format(time.RFC3339)
		}
	}
	if cpus, err := cpu.InfoWithContext(ctx); err == nil && len(cpus) > 0 {
		h.CPUModel = cpus[0].ModelName
		h.CPUVendor = cpus[0].VendorID
		h.CPUMHz = round2(cpus[0].Mhz)
	}
	if n, err := cpu.CountsWithContext(ctx, false); err == nil {
		h.CPUCoresPhysical = n
	}
	if n, err := cpu.CountsWithContext(ctx, true); err == nil {
		h.CPUCoresLogical = n
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil && vm != nil {
		h.MemTotalMB = vm.Total / bytesPerMB
		h.MemAvailableMB = vm.Available / bytesPerMB
		h.MemUsedPercent = round2(vm.UsedPercent)
	}
	if sm, err := mem.SwapMemoryWithContext(ctx); err == nil && sm != nil {
		h.SwapTotalMB = sm.Total / bytesPerMB
	}
	if avg, err := load.AvgWithContext(ctx); err == nil && avg != nil {
		h.LoadAvg1, h.LoadAvg5, h.LoadAvg15 = round2(avg.Load1), round2(avg.Load5), round2(avg.Load15)
	}
	if temps, err := sensors.TemperaturesWithContext(ctx); err == nil {
		for _, t := range temps {
			if t.Temperature > h.TempMaxC {
				h.TempMaxC = round2(t.Temperature)
			}
		}
	}

	// A container sees its host's firmware tables; reporting those as its
	// own would give every container on a node the node's serial number.
	if !(h.VirtualizationRole == "guest" && (h.VirtualizationSystem == "lxc" || h.VirtualizationSystem == "docker" || h.VirtualizationSystem == "podman")) && !inHAOSAddon() {
		id := cachedIdentity(ctx)
		h.Manufacturer, h.Model, h.Serial, h.BIOSDate, h.Chassis = id.Manufacturer, id.Model, id.Serial, id.BIOSDate, id.Chassis
		if h.VirtualizationRole == "guest" {
			h.Chassis = "virtual"
		}
	} else {
		h.Chassis = "container"
	}

	// A single row, so the group-rule engine can address it the same way it
	// addresses every other sensor (hardware.cpu_model, hardware.uptime_hours).
	return []proto.HardwareInfo{h}, nil
}

func round2(f float64) float64 {
	return float64(int64(f*100+0.5)) / 100
}

// parseQuser reads `quser` (query user), whose columns line up under its
// header rather than being delimited:
//
//	 USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME
//	>alex                  console             1  Active      none   10/17/2026 9:02 PM
//	 bob                                       2  Disc        1:05   10/16/2026 8:10 AM
//
// Windows translates the header and the state, and writes the time its own
// way, so nothing here reads a word: a row is a name in a column of fixed
// width, then a session name unless it is disconnected, then the numeric ID.
func parseQuser(out string, loc *time.Location) []proto.LoggedInUser {
	const nameWidth = 22 // the current-session mark and the user name
	users := []proto.LoggedInUser{}
	lines := strings.Split(strings.ReplaceAll(out, "\r", ""), "\n")
	for _, line := range lines[1:] {
		// Characters, not bytes: "jörg" is as wide as "jorg".
		cells := []rune(line)
		if len(cells) <= nameWidth {
			continue
		}
		name := strings.TrimSpace(strings.TrimLeft(string(cells[:nameWidth]), "> "))
		f := strings.Fields(string(cells[nameWidth:]))
		terminal := "disconnected"
		if len(f) > 0 && !isDigits(f[0]) {
			terminal, f = f[0], f[1:]
		}
		if name == "" || len(f) < 2 || !isDigits(f[0]) {
			continue
		}
		u := proto.LoggedInUser{User: name, Terminal: terminal, State: "Active"}
		if terminal == "disconnected" {
			u.State = "Disc"
		}
		u.SessionID, _ = strconv.Atoi(f[0])
		// The time is the end of the row, from its date on; the idle time
		// before it ("1:05", "3+02:10", "none", ".") is never a date.
		for i := 2; i < len(f); i++ {
			if quserDate.MatchString(f[i]) {
				u.Started = quserTime(f[i:], loc)
				break
			}
		}
		users = append(users, u)
	}
	return users
}

// The states of a Windows session that matter here (WTS_CONNECTSTATE_CLASS).
const wtsDisconnected = 4

// windowsSession turns what Windows says about a session into what parseQuser
// makes of quser's row for it: lower-case names, no session name once it is
// disconnected, and only sessions somebody is signed in to. logon is a
// FILETIME, 0 when unknown.
func windowsSession(user, station string, id, state uint32, logon int64) (proto.LoggedInUser, bool) {
	if user == "" {
		return proto.LoggedInUser{}, false // the services' session, or a sign-in screen
	}
	u := proto.LoggedInUser{User: strings.ToLower(user), Terminal: strings.ToLower(station), SessionID: int(id), State: "Active"}
	if state == wtsDisconnected || station == "" {
		u.Terminal, u.State = "disconnected", "Disc"
	}
	const filetimeToUnix = 116444736000000000 // 1601 to 1970, in 100 ns
	if logon > filetimeToUnix {
		u.Started = time.Unix((logon-filetimeToUnix)/1e7, 0).UTC().Format(time.RFC3339)
	}
	return u, true
}

func isDigits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}

var quserDate = regexp.MustCompile(`^\d{1,4}([./-])\d{1,2}[./-]\d{1,4}\.?$`)

// quserTime reads a logon time as RFC 3339 in UTC, or "" when it cannot be
// told what the time means: 03/04/2026 is April in London and March in New
// York, and only a 12-hour clock or a day above 12 says which.
func quserTime(f []string, loc *time.Location) string {
	date, clock := strings.TrimSuffix(f[0], "."), strings.ToUpper(strings.Join(f[1:], " "))
	var dates []string
	switch {
	case len(date) > 4 && isDigits(date[:4]):
		date = strings.NewReplacer("/", "-", ".", "-").Replace(date)
		dates = []string{"2006-1-2"}
	case strings.ContainsAny(date, ".-"):
		date = strings.ReplaceAll(date, "-", ".")
		dates = []string{"2.1.2006"}
	case strings.HasSuffix(clock, "M"):
		dates = []string{"1/2/2006", "2/1/2006"} // the United States first, as before
	default:
		dates = []string{"1/2/2006", "2/1/2006"}
		if _, err := time.Parse(dates[0], date); err == nil {
			d, err := time.Parse(dates[1], date)
			if m, _ := time.Parse(dates[0], date); err == nil && !m.Equal(d) {
				return ""
			}
		}
	}
	for _, d := range dates {
		for _, c := range []string{"3:04 PM", "15:04"} {
			if t, err := time.ParseInLocation(d+" "+c, date+" "+clock, loc); err == nil {
				return t.UTC().Format(time.RFC3339)
			}
		}
	}
	return ""
}
