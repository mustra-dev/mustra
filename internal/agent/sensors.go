package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"
	"howett.net/plist"

	"github.com/mustra-dev/mustra/internal/cmdsecret"
	"github.com/mustra-dev/mustra/internal/pkgdb"
	"github.com/mustra-dev/mustra/internal/proto"
)

// collectProcesses lists currently running processes. gopsutil's process
// package is genuinely cross-platform, unlike services/installed-apps
// below, so this needs no OS branching.
// maxCmdlineChars bounds what a process reports for its command line. Long
// enough to keep the arguments that matter for working out what something
// was doing, short enough that a pathological one cannot bloat the sensor.
const maxCmdlineChars = 512

// truncate cuts s after n bytes, and never inside a character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return strings.ToValidUTF8(s[:n], "") + "…"
}

func collectProcesses(ctx context.Context) ([]proto.ProcessInfo, error) {
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, fmt.Errorf("list processes: %w", err)
	}
	out := make([]proto.ProcessInfo, 0, len(procs))
	for _, p := range procs {
		name, err := p.NameWithContext(ctx)
		if err != nil {
			continue // process exited between listing and inspection; skip rather than fail the whole sensor
		}
		info := proto.ProcessInfo{PID: p.Pid, Name: name}
		if ppid, err := p.PpidWithContext(ctx); err == nil {
			info.PPID = ppid
		}
		if cmd, err := p.CmdlineWithContext(ctx); err == nil {
			// Bounded here rather than at the server: an unbounded command
			// line is paid for on every collection by every endpoint, and a
			// Java service's classpath alone can run to kilobytes.
			info.Cmdline = truncate(cmdsecret.Redact(cmd), maxCmdlineChars)
		}
		if cpu, err := p.CPUPercentWithContext(ctx); err == nil {
			info.CPUPercent = cpu
		}
		if mp, err := p.MemoryPercentWithContext(ctx); err == nil {
			info.MemPercent = mp
		}
		if mi, err := p.MemoryInfoWithContext(ctx); err == nil && mi != nil {
			info.MemRSSMB = mi.RSS / (1024 * 1024)
		}
		if user, err := p.UsernameWithContext(ctx); err == nil {
			info.Username = user
		}
		out = append(out, info)
	}
	return out, nil
}

// collectServices lists OS services. No single library covers Linux
// (systemd), macOS (launchd), and Windows (SCM) — each is shelled out to
// its native inventory command rather than pulling in three more
// dependencies for something this agent-footprint-sensitive.
func collectServices(ctx context.Context) ([]proto.ServiceInfo, error) {
	if inHAOSAddon() {
		return collectServicesHAOS(ctx)
	}
	switch runtime.GOOS {
	case "linux":
		return collectServicesLinux(ctx)
	case "darwin":
		return collectServicesDarwin(ctx)
	case "freebsd":
		return collectServicesFreeBSD(ctx)
	case "windows":
		return collectServicesWindows(ctx)
	default:
		return nil, fmt.Errorf("services sensor not supported on %s", runtime.GOOS)
	}
}

// errSensorUnsupported marks what this endpoint can never collect, as opposed
// to a collection that went wrong.
var errSensorUnsupported = errors.New("not supported here")

// Containers, and distributions on runit, s6 or dinit. Not an empty list: that
// would say that a service somebody asks about is not installed.
var errServicesUnsupported = fmt.Errorf("services are %w: this system was started by neither systemd nor OpenRC", errSensorUnsupported)

func collectServicesLinux(ctx context.Context) ([]proto.ServiceInfo, error) {
	_, err := exec.LookPath("systemctl")
	if err != nil {
		if _, err := exec.LookPath("rc-status"); err != nil {
			return nil, errServicesUnsupported
		}
		services, err := collectServicesOpenRC(ctx)
		if err == nil && len(services) == 0 {
			// Installed, but it is not what started this system.
			return nil, errServicesUnsupported
		}
		return services, err
	}
	out, err := exec.CommandContext(ctx, "systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain").Output()
	if err != nil {
		// A container has systemctl when a package brought it along.
		if !hasSystemd() {
			return nil, errServicesUnsupported
		}
		return nil, fmt.Errorf("systemctl list-units: %w", err)
	}
	var services []proto.ServiceInfo
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		// UNIT LOAD ACTIVE SUB DESCRIPTION
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 {
			continue
		}
		// Only mentioned by another unit, not installed. One that still runs
		// after its file was removed is there.
		if fields[1] == "not-found" && fields[2] == "inactive" {
			continue
		}
		services = append(services, proto.ServiceInfo{
			Name:   strings.TrimSuffix(fields[0], ".service"),
			Status: fields[3], // SUB state: running, dead, exited, ...
		})
	}
	return services, sc.Err()
}

// collectServicesOpenRC lists OpenRC services (Alpine) from `rc-status
// -a`: "name [ state ]" lines under runlevel headings. A service in
// several runlevels is listed once.
func collectServicesOpenRC(ctx context.Context) ([]proto.ServiceInfo, error) {
	out, err := exec.CommandContext(ctx, "rc-status", "-a", "--nocolor").Output()
	if err != nil {
		return nil, fmt.Errorf("rc-status: %w", err)
	}
	return parseRCStatus(string(out)), nil
}

func parseRCStatus(out string) []proto.ServiceInfo {
	var services []proto.ServiceInfo
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		open, close := strings.IndexByte(line, '['), strings.LastIndexByte(line, ']')
		if open <= 0 || close <= open {
			continue
		}
		name := strings.TrimSpace(line[:open])
		state := strings.TrimSpace(line[open+1 : close])
		if name == "" || strings.Contains(name, " ") || seen[name] {
			continue
		}
		seen[name] = true
		services = append(services, proto.ServiceInfo{Name: name, Status: state})
	}
	return services
}

func collectServicesDarwin(ctx context.Context) ([]proto.ServiceInfo, error) {
	out, err := exec.CommandContext(ctx, "launchctl", "list").Output()
	if err != nil {
		return nil, fmt.Errorf("launchctl list: %w", err)
	}
	return parseLaunchdServices(string(out)), nil
}

// parseLaunchdServices reads `launchctl list`: a header, then "PID Status
// Label" with "-" for a job that is not running. A label may hold spaces.
func parseLaunchdServices(out string) []proto.ServiceInfo {
	var services []proto.ServiceInfo
	for i, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if i == 0 || len(fields) < 3 {
			continue
		}
		status := "stopped"
		if fields[0] != "-" {
			status = "running"
		}
		services = append(services, proto.ServiceInfo{Name: strings.Join(fields[2:], " "), Status: status})
	}
	return services
}

// collectServicesWindows lists Win32 services from the Service Control
// Manager (sensors_native_windows.go).
func collectServicesWindows(ctx context.Context) ([]proto.ServiceInfo, error) {
	return collectServicesNative(ctx)
}

func windowsServiceStatus(v int) string {
	switch v {
	case 1:
		return "stopped"
	case 4:
		return "running"
	case 2, 3, 6, 7:
		return "changing"
	case 5:
		return "paused"
	default:
		return "unknown"
	}
}

func windowsServiceStartType(v int) string {
	switch v {
	case 0, 1:
		return "boot/system"
	case 2:
		return "automatic"
	case 3:
		return "manual"
	case 4:
		return "disabled"
	default:
		return ""
	}
}

// collectInstalledApps lists installed applications/packages.
func collectInstalledApps(ctx context.Context) ([]proto.InstalledApp, error) {
	if inHAOSAddon() {
		return collectAppsHAOS(ctx)
	}
	switch runtime.GOOS {
	case "linux":
		return collectAppsLinux(ctx)
	case "darwin":
		return collectAppsDarwin(ctx)
	case "freebsd":
		return collectAppsFreeBSD(ctx)
	case "windows":
		return collectAppsWindows(ctx)
	default:
		return nil, fmt.Errorf("installed_apps sensor not supported on %s", runtime.GOOS)
	}
}

var errAppsUnsupported = fmt.Errorf("installed apps are %w: no known package manager (dpkg, rpm, apk, pacman)", errSensorUnsupported)

// collectAppsLinux asks each package tool in turn. One with no packages is
// not the system's own: Fedora and Arch ship dpkg, and Debian rpm, for
// building packages for the other. So an empty answer counts only when no
// other tool failed: the one that did may hold the packages.
func collectAppsLinux(ctx context.Context) ([]proto.InstalledApp, error) {
	empty := false
	var failed error
	note := func(tool string, err error) {
		if !errors.Is(err, exec.ErrNotFound) && failed == nil {
			failed = fmt.Errorf("%s: %w", tool, err)
		}
	}
	if out, err := exec.CommandContext(ctx, "dpkg-query", "-W",
		"-f=${Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n").Output(); err == nil {
		if apps := parseDpkgApps(out); len(apps) > 0 {
			return apps, nil
		}
		empty = true
	} else {
		note("dpkg-query", err)
	}
	if out, err := exec.CommandContext(ctx, "rpm", "-qa", "--qf", rpmAppsFormat+rpmModuleFormat).Output(); err == nil {
		// An rpm that does not know module streams (SUSE's) says so for each
		// package, prints nothing and still ends well.
		if apps := parseRPMApps(out); len(apps) > 0 {
			return apps, nil
		}
	}
	if out, err := exec.CommandContext(ctx, "rpm", "-qa", "--qf", rpmAppsFormat+"\n").Output(); err == nil {
		if apps := parseRPMApps(out); len(apps) > 0 {
			return apps, nil
		}
		empty = true
	} else {
		note("rpm", err)
	}
	if apkPresent() {
		return collectAppsAPK()
	}
	if pacmanPresent() {
		return collectAppsPacman()
	}
	if failed != nil {
		return nil, fmt.Errorf("list installed packages: %w", failed)
	}
	if empty {
		return nil, nil
	}
	return nil, errAppsUnsupported
}

// dpkgInstallDate is when the package's file list was last written —
// its install or last upgrade. dpkg keeps no other install record.
func dpkgInstallDate(pkg, arch string) string {
	for _, name := range []string{pkg + ".list", pkg + ":" + arch + ".list"} {
		if st, err := os.Stat("/var/lib/dpkg/info/" + name); err == nil {
			return st.ModTime().UTC().Format("2006-01-02")
		}
	}
	return ""
}

// parseDpkgApps reads dpkg-query's "package, version, architecture, source
// package, source version, status" lines. A package that was removed but not
// purged stays listed, as config-files, and is not installed.
func parseDpkgApps(out []byte) []proto.InstalledApp {
	var apps []proto.InstalledApp
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 2 || f[0] == "" || len(f) >= 6 && f[5] == "config-files" {
			continue
		}
		app := proto.InstalledApp{Name: f[0], Version: f[1]}
		if len(f) >= 3 {
			app.InstallDate = dpkgInstallDate(f[0], f[2])
		}
		if len(f) >= 5 {
			app.Source, app.SourceVersion = f[3], f[4]
		}
		apps = append(apps, app)
	}
	return apps
}

// What rpm is asked about each package. The last field is only known to newer
// ones.
const (
	rpmAppsFormat   = `%{NAME}\t%{VERSION}-%{RELEASE}\t%{INSTALLTIME}\t%{EPOCH}\t%{SOURCERPM}\t%{VENDOR}`
	rpmModuleFormat = `\t%{MODULARITYLABEL}\n`
)

// parseRPMApps reads what rpm answers to rpmAppsFormat. Every package gets a
// Source: that is how the server tells that epochs are reported.
func parseRPMApps(out []byte) []proto.InstalledApp {
	var apps []proto.InstalledApp
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		f := strings.Split(sc.Text(), "\t")
		if len(f) < 6 || f[0] == "" || f[0] == "gpg-pubkey" { // a signing key kept as a package
			continue
		}
		for i := range f {
			if f[i] == "(none)" {
				f[i] = ""
			}
		}
		app := proto.InstalledApp{Name: f[0], Version: f[1], InstallDate: rpmInstallDate("", f[2]), Publisher: f[5]}
		if f[3] != "0" {
			app.Epoch = f[3]
		}
		if app.Source, app.SourceVersion = pkgdb.SourceRPM(f[4]); app.Source == "" {
			app.Source, app.SourceVersion = app.Name, app.Version
		}
		if len(f) > 6 {
			app.Module = pkgdb.ModuleStream(f[6])
		}
		apps = append(apps, app)
	}
	return apps
}

func rpmInstallDate(_, epoch string) string {
	n, err := strconv.ParseInt(strings.TrimSpace(epoch), 10, 64)
	if err != nil || n <= 0 {
		return ""
	}
	return time.Unix(n, 0).UTC().Format("2006-01-02")
}

// parseTabbedApps reads "name\tversion[\textra]" lines; installDate turns
// the name and the extra column into an install date, if it can.
func parseTabbedApps(out []byte, installDate func(name, extra string) string) []proto.InstalledApp {
	var apps []proto.InstalledApp
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), "\t", 3)
		if len(parts) == 0 || parts[0] == "" {
			continue
		}
		app := proto.InstalledApp{Name: parts[0]}
		if len(parts) >= 2 {
			app.Version = parts[1]
		}
		if len(parts) == 3 && installDate != nil {
			app.InstallDate = installDate(parts[0], parts[2])
		}
		apps = append(apps, app)
	}
	return apps
}

func collectAppsDarwin(ctx context.Context) ([]proto.InstalledApp, error) {
	var apps []proto.InstalledApp
	for _, bundle := range appBundles(ctx, "/Applications") {
		if ctx.Err() != nil {
			return apps, ctx.Err()
		}
		app := proto.InstalledApp{Name: strings.TrimSuffix(filepath.Base(bundle), ".app")}
		app.Version, app.Executable = appBundleInfo(bundle)
		if st, err := os.Stat(bundle); err == nil {
			app.InstallDate = st.ModTime().UTC().Format("2006-01-02")
		}
		// Spotlight records the last launch; "(null)" when it never
		// indexed the bundle or the app was never opened.
		if out, err := exec.CommandContext(ctx, "mdls", "-name", "kMDItemLastUsedDate", "-raw", bundle).Output(); err == nil {
			if t, err := time.Parse("2006-01-02 15:04:05 -0700", strings.TrimSpace(string(out))); err == nil {
				app.LastUsed = t.UTC().Format(time.RFC3339)
			}
		}
		apps = append(apps, app)
	}
	return apps, ctx.Err()
}

// How far below /Applications apps are looked for: vendors use a folder, some
// one more inside it. The number of folders keeps a file share or a source
// tree somebody put there from using up the sensor's time.
const (
	maxAppDepth   = 3
	maxAppFolders = 300
)

// appBundles lists the app bundles in root and its subfolders, those nearest
// to root first. It does not look inside a bundle, whose helpers are not
// installed apps, nor through a link to a folder. A linked app counts: since
// macOS 13 Safari is a link into a system volume.
func appBundles(ctx context.Context, root string) []string {
	type folder struct {
		path  string
		depth int
	}
	var bundles []string
	seen := map[string]bool{}
	queue := []folder{{root, 0}}
	for i := 0; i < len(queue) && ctx.Err() == nil; i++ {
		entries, err := os.ReadDir(queue[i].path)
		if err != nil {
			continue // it may not be there or not be readable; the others still count
		}
		for _, e := range entries {
			path := filepath.Join(queue[i].path, e.Name())
			if !strings.HasSuffix(e.Name(), ".app") {
				if e.IsDir() && queue[i].depth < maxAppDepth && len(queue) < maxAppFolders {
					queue = append(queue, folder{path, queue[i].depth + 1})
				}
				continue
			}
			real, err := filepath.EvalSymlinks(path)
			if err != nil || seen[real] {
				continue
			}
			if st, err := os.Stat(real); err != nil || !st.IsDir() {
				continue
			}
			seen[real] = true
			bundles = append(bundles, path)
		}
	}
	return bundles
}

// appBundleInfo reads an app's version and program name from its Info.plist.
// Not through plutil -convert json: JSON has no dates and no binary data, so
// plutil refuses the whole file when any key holds one.
func appBundleInfo(bundle string) (version, executable string) {
	f, err := os.Open(bundle + "/Contents/Info.plist")
	if err != nil {
		f, err = openWrappedInfoPlist(bundle)
	}
	if err != nil {
		return "", ""
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxInfoPlist+1))
	if err != nil || len(raw) > maxInfoPlist {
		return "", ""
	}
	var info map[string]any
	if _, err := plist.Unmarshal(raw, &info); err != nil {
		return "", ""
	}
	version, _ = info["CFBundleShortVersionString"].(string)
	executable, _ = info["CFBundleExecutable"].(string)
	return strings.TrimSpace(version), strings.ToLower(strings.TrimSpace(executable))
}

// openWrappedInfoPlist opens the Info.plist of an iPhone or iPad app on an
// Apple silicon Mac. Its bundle only wraps the app: WrappedBundle links to
// Wrapper/<Name>.app, which has no Contents folder. The link is followed
// inside the bundle only, since whoever made the bundle chose its target.
func openWrappedInfoPlist(bundle string) (*os.File, error) {
	root, err := os.OpenRoot(bundle)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Open("WrappedBundle/Info.plist")
}

const maxInfoPlist = 4 << 20

// collectAppsWindows reads the Uninstall registry keys in-process
// (sensors_native_windows.go).
func collectAppsWindows(ctx context.Context) ([]proto.InstalledApp, error) {
	raw, err := collectAppsNative(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the uninstall registry: %w", err)
	}
	lastRun := prefetchLastRun()
	apps := make([]proto.InstalledApp, 0, len(raw))
	for _, a := range raw {
		app := proto.InstalledApp{Name: a.DisplayName, Version: a.DisplayVersion, Publisher: a.Publisher}
		if d := strings.TrimSpace(a.InstallDate); len(d) == 8 { // yyyymmdd
			app.InstallDate = d[:4] + "-" + d[4:6] + "-" + d[6:]
		}
		if exe := exeFromDisplayIcon(a.DisplayIcon); exe != "" {
			app.Executable = exe
			if t, ok := lastRun[strings.ToUpper(exe)+".EXE"]; ok {
				app.LastUsed = t.UTC().Format(time.RFC3339)
			}
		}
		apps = append(apps, app)
	}
	return apps, nil
}

// exeFromDisplayIcon takes the program's own icon path — which is the
// program itself for most installers ("C:\...\chrome.exe,0") — and returns
// the lower-case base name without ".exe". Anything that is not an .exe
// (an .ico, a DLL resource) yields "".
func exeFromDisplayIcon(icon string) string {
	p := strings.Trim(strings.TrimSpace(icon), `"`)
	if i := strings.LastIndex(p, ","); i > 0 {
		p = p[:i]
	}
	p = strings.Trim(strings.TrimSpace(p), `"`)
	if i := strings.LastIndexAny(p, `\/`); i >= 0 {
		p = p[i+1:]
	}
	l := strings.ToLower(p)
	if !strings.HasSuffix(l, ".exe") {
		return ""
	}
	return strings.TrimSuffix(l, ".exe")
}

// prefetchLastRun reads C:\Windows\Prefetch: each NAME.EXE-HASH.pf is
// rewritten when that program runs, so its modification time is the last
// launch. Needs SYSTEM (the agent is), and prefetch enabled — server SKUs
// often have it off, which just means an empty map.
func prefetchLastRun() map[string]time.Time {
	out := map[string]time.Time{}
	if runtime.GOOS != "windows" {
		return out
	}
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	entries, err := os.ReadDir(root + `\Prefetch`)
	if err != nil {
		return out
	}
	for _, e := range entries {
		name := strings.ToUpper(e.Name())
		if !strings.HasSuffix(name, ".PF") {
			continue
		}
		i := strings.LastIndex(name, "-")
		if i <= 0 {
			continue
		}
		exe := name[:i]
		info, err := e.Info()
		if err != nil {
			continue
		}
		if t, ok := out[exe]; !ok || info.ModTime().After(t) {
			out[exe] = info.ModTime()
		}
	}
	return out
}
