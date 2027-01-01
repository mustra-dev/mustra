package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/proto"
)

// collectPatches lists available (not yet installed) OS updates. Like
// services/installed-apps, no cross-platform library covers this — each OS
// shells out to its own native update-listing command.
//
// nc/agentID (may be nil/"" in tests) are used only on Linux, to ask the
// server whether a Scan Management patch list overrides the host's native
// repos for this collection — see fetchPatchListOverride.
func collectPatches(ctx context.Context, nc *gonats.Conn, agentID string) ([]proto.PatchInfo, error) {
	switch runtime.GOOS {
	case "linux":
		patches, err := collectPatchesLinux(ctx, nc, agentID)
		if err == nil && !inHAOSAddon() {
			patches = append(patches, defaultCommunityApps.pending(ctx)...)
		}
		return patches, err
	case "darwin":
		return collectPatchesDarwin(ctx)
	case "freebsd":
		return collectPatchesFreeBSD(ctx)
	case "windows":
		return collectPatchesWindows(ctx)
	default:
		return nil, fmt.Errorf("patches sensor not supported on %s", runtime.GOOS)
	}
}

// dpkgStatus is the list of what dpkg installed, empty or absent on a system
// that is not built from .deb packages.
var dpkgStatus = "/var/lib/dpkg/status"

// aptPresent says whether apt looks after this system. Fedora and Arch offer
// apt too, for building Debian packages; asked there, it knows of no updates
// and the endpoint would look fully patched.
func aptPresent() bool {
	if _, err := exec.LookPath("apt-get"); err != nil {
		return false
	}
	info, err := os.Stat(dpkgStatus)
	return err == nil && info.Size() > 0
}

// inEnglish has a command write its messages in English, for output that is
// read here: a service runs in the language of the system. Only the messages:
// what the command installs keeps the system's character set.
func inEnglish(cmd *exec.Cmd) *exec.Cmd {
	cmd.Env = append(cmd.Environ(), "LANGUAGE=", "LC_ALL=", "LC_MESSAGES=C")
	return cmd
}

var errPatchesUnsupported = fmt.Errorf("pending updates are %w: no supported package manager found (tried apt-get, dnf, yum, zypper, apk, pacman)", errSensorUnsupported)

// collectPatchesLinux tries apt (Debian/Ubuntu) first, then dnf/yum
// (Fedora/RHEL/derivatives) — whichever package manager is actually
// present, same pattern as collectAppsLinux.
func collectPatchesLinux(ctx context.Context, nc *gonats.Conn, agentID string) ([]proto.PatchInfo, error) {
	if inHAOSAddon() {
		return collectPatchesHAOS(ctx)
	}
	// Asked only where the sources can be replaced.
	sources := func(family string) ([]string, error) {
		override, err := fetchPatchListOverride(ctx, nc, agentID, false)
		if err != nil || override.OSFamily != family {
			return nil, err
		}
		return override.Repos, nil
	}
	if aptPresent() {
		repos, err := sources("apt")
		if err != nil {
			return nil, err
		}
		return collectPatchesAPT(ctx, repos)
	}
	if zypperPresent() {
		return collectPatchesZypper(ctx)
	}
	if mgr, err := exec.LookPath("dnf"); err == nil {
		repos, err := sources("dnf")
		if err != nil {
			return nil, err
		}
		return collectPatchesDNF(ctx, mgr, repos)
	}
	if mgr, err := exec.LookPath("yum"); err == nil {
		repos, err := sources("dnf")
		if err != nil {
			return nil, err
		}
		return collectPatchesDNF(ctx, mgr, repos)
	}
	if apkPresent() {
		return collectPatchesAPK(ctx)
	}
	if pacmanPresent() {
		return collectPatchesPacman(ctx)
	}
	return nil, errPatchesUnsupported
}

// writeSourcesTempFile writes a Scan Management patch list's repo lines
// (already full sources.list-format lines) to a temp file apt can be
// pointed at via -o Dir::Etc::sourcelist, fully isolated from the host's
// real /etc/apt/sources.list(.d) — nothing here ever touches the host's
// actual repo config.
func writeSourcesTempFile(repos []string) (string, error) {
	f, err := os.CreateTemp("", "mustra-sources-*.list")
	if err != nil {
		return "", fmt.Errorf("create scoped sources file: %w", err)
	}
	defer f.Close()
	for _, line := range repos {
		if _, err := f.WriteString(line + "\n"); err != nil {
			os.Remove(f.Name())
			return "", fmt.Errorf("write scoped sources file: %w", err)
		}
	}
	return f.Name(), nil
}

// collectPatchesAPT reads the upgradable-package list. With no override,
// it deliberately doesn't run `apt-get update` first (that's a network
// call with its own failure modes, and would make every periodic sensor
// collection touch the network) — it reads whatever apt's package cache
// currently has, reflecting the last time anyone (a cron job, a manual
// apt-get update, or applyPatchesLinux below) refreshed it. With a Scan
// Management override, it does run a scoped `apt-get update` first — that
// network call is the whole point of assigning a patch list, and it's
// bounded to just the assigned repos, never the host's real ones.
func collectPatchesAPT(ctx context.Context, repos []string) ([]proto.PatchInfo, error) {
	args := []string{"list", "--upgradable"}
	var scopeArgs []string
	if len(repos) > 0 {
		sourceFile, err := writeSourcesTempFile(repos)
		if err != nil {
			return nil, err
		}
		defer os.Remove(sourceFile)
		scopeArgs = []string{"-o", "Dir::Etc::sourcelist=" + sourceFile, "-o", "Dir::Etc::sourceparts=/dev/null"}
		update := inEnglish(exec.CommandContext(ctx, "apt-get", append([]string{"update"}, scopeArgs...)...))
		if out, err := update.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("scoped apt-get update: %w: %s", err, out)
		}
		args = append(args, scopeArgs...)
	}
	out, err := inEnglish(exec.CommandContext(ctx, "apt", args...)).Output()
	if err != nil {
		return nil, fmt.Errorf("apt list --upgradable: %w", err)
	}
	held := aptHeld(ctx)
	var patches []proto.PatchInfo
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "Listing...") {
			continue
		}
		// format: pkgname/suite newversion arch [upgradable from: oldversion]
		nameEnd := strings.IndexAny(line, "/ ")
		if nameEnd < 0 {
			continue
		}
		name := line[:nameEnd]
		// apt list shows held packages as upgradable, but a hold is the
		// administrator saying not to; listing one failed every job.
		if held[name] {
			continue
		}
		fields := strings.Fields(line)
		newVersion := ""
		if len(fields) >= 2 {
			newVersion = fields[1]
		}
		currentVersion := ""
		if idx := strings.Index(line, "upgradable from: "); idx >= 0 {
			currentVersion = strings.TrimSuffix(line[idx+len("upgradable from: "):], "]")
		}
		severity := ""
		if strings.Contains(line, "-security") {
			severity = "security"
		}
		patches = append(patches, proto.PatchInfo{Name: name, CurrentVersion: currentVersion, NewVersion: newVersion, Severity: severity})
	}
	names := make([]string, 0, len(patches))
	for _, p := range patches {
		names = append(names, p.Name)
	}
	// As with a hold: listed, it failed every job, since apt does not
	// install it here yet.
	if phased := aptPhased(ctx, names, scopeArgs); len(phased) > 0 {
		patches = slices.DeleteFunc(patches, func(p proto.PatchInfo) bool { return phased[p.Name] })
	}
	return patches, sc.Err()
}

// collectPatchesDNF lists available updates. With a Scan Management
// override, --disablerepo=* plus a --enablerepo= per assigned repo ID
// whitelists exactly those repos for this one invocation without touching
// the host's actual repo config — repos must already be configured on the
// host (dnf's repo IDs reference existing .repo files; this doesn't create
// new ones), matching the doc comment on collectPatchesLinux.
func collectPatchesDNF(ctx context.Context, mgr string, repos []string) ([]proto.PatchInfo, error) {
	args := []string{"check-update"}
	if len(repos) > 0 {
		args = append(args, "--disablerepo=*")
		for _, r := range repos {
			args = append(args, "--enablerepo="+r)
		}
	}
	// check-update exits 100 when updates ARE available (not an error) and
	// 0 when the system is fully up to date — only a genuine non-{0,100}
	// exit is a real failure.
	out, err := inEnglish(exec.CommandContext(ctx, mgr, args...)).Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 100 {
			return nil, fmt.Errorf("%s check-update: %w", mgr, err)
		}
	}
	return parseDNFCheckUpdate(out)
}

// parseDNFCheckUpdate reads the updates: "name.arch  version  repository".
// dnf 4 also prints the progress of downloading repository data there, and
// ends with an "Obsoleting Packages" section that names each replacement
// again and, under it, the installed package it replaces. yum 3, on Amazon
// Linux 2 and CentOS 7, goes on in the next line where a column is too narrow.
func parseDNFCheckUpdate(out []byte) ([]proto.PatchInfo, error) {
	var patches []proto.PatchInfo
	var fields []string // of the update being read
	done := func() {
		if len(fields) == 3 && strings.Contains(fields[0], ".") {
			patches = append(patches, proto.PatchInfo{Name: fields[0], NewVersion: fields[1]})
		}
		fields = nil
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "Obsoleting") {
			break
		}
		line := strings.Fields(sc.Text())
		if len(line) >= 3 || !strings.HasPrefix(sc.Text(), " ") {
			done()
		}
		fields = append(fields, line...)
	}
	done()
	return patches, sc.Err()
}

// collectPatchesDarwin lists pending macOS updates via softwareupdate,
// which is the only supported interface to it (no library, no JSON output
// mode) — its plain-text output uses one line per update prefixed "* ".
func collectPatchesDarwin(ctx context.Context) ([]proto.PatchInfo, error) {
	updates, err := listSoftwareUpdates(ctx)
	if err != nil {
		return nil, err
	}
	patches := make([]proto.PatchInfo, 0, len(updates))
	for _, u := range updates {
		patches = append(patches, u.PatchInfo)
	}
	return patches, nil
}

// macUpdate is one entry of softwareupdate -l: what the console shows,
// and the label softwareupdate installs it by.
type macUpdate struct {
	proto.PatchInfo
	Label string
}

func listSoftwareUpdates(ctx context.Context) ([]macUpdate, error) {
	out, err := exec.CommandContext(ctx, "softwareupdate", "-l").CombinedOutput()
	if err != nil {
		// softwareupdate exits non-zero when there's simply nothing to
		// update — treat that as "no patches", not a collection failure,
		// same reasoning as apt/dnf's exit-code handling above.
		if strings.Contains(string(out), "No new software available") {
			return nil, nil
		}
		return nil, fmt.Errorf("softwareupdate -l: %w: %s", err, lastLine(string(out), err))
	}
	return parseSoftwareUpdateList(string(out)), nil
}

// parseSoftwareUpdateList reads softwareupdate -l. Each update is two
// lines, an identifier and its details:
//
//   - Label: macOS Tahoe 26.7.1-25G241
//     Title: macOS Tahoe 26.7.1, Version: 26.7.1, Size: 3912000KiB, Recommended: YES, Action: restart,
//
// (before macOS 10.15: "* Safari13.0.4MojaveAuto-13.0.4" then
// "Safari (13.0.4), 69012K [recommended] [restart]"). The console shows
// the title and version; the label, which is only an install handle, used
// to be shown instead, prefix and all.
func parseSoftwareUpdateList(out string) []macUpdate {
	var updates []macUpdate
	var cur *macUpdate
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "*") {
			label := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(strings.TrimPrefix(line, "*")), "Label:"))
			if label == "" {
				cur = nil
				continue
			}
			updates = append(updates, macUpdate{Label: label, PatchInfo: proto.PatchInfo{Name: label}})
			cur = &updates[len(updates)-1]
			continue
		}
		if cur == nil || line == "" {
			continue
		}
		if strings.HasPrefix(line, "Title:") {
			fields := map[string]string{}
			key := ""
			for _, part := range strings.Split(line, ", ") {
				part = strings.TrimSuffix(strings.TrimSpace(part), ",")
				if k, v, ok := strings.Cut(part, ": "); ok && !strings.Contains(k, " ") {
					key = k
					fields[key] = strings.TrimSpace(v)
				} else if key != "" {
					fields[key] += ", " + part // a comma inside the value
				}
			}
			if t := fields["Title"]; t != "" {
				cur.Name = t
			}
			cur.NewVersion = fields["Version"]
			cur.RestartRequired = strings.EqualFold(fields["Action"], "restart")
		} else if m := oldUpdateDetail.FindStringSubmatch(line); m != nil {
			cur.Name, cur.NewVersion = strings.TrimSpace(m[1]), m[2]
			cur.RestartRequired = strings.Contains(line, "[restart]")
		}
		// Apple's title omits the version ("Safari", "Safari 27.0"); the
		// version is its own column, so a bare title stays as it is.
		cur = nil
	}
	return updates
}

var oldUpdateDetail = regexp.MustCompile(`^(.+?) \(([^)]+)\)`)

// collectPatchesWindows uses the Windows Update Agent COM API directly
// (CreateUpdateSearcher) rather than the PSWindowsUpdate module, which
// isn't installed by default — this works on a stock Windows install with
// no prerequisites. Drivers, feature updates and hotpatches are told apart
// from ordinary updates (winupdate.go).
func collectPatchesWindows(ctx context.Context) ([]proto.PatchInfo, error) {
	// Stderr is captured and folded into the error rather than discarded:
	// a killed or failing powershell reports nothing but "exit status 1",
	// which is indistinguishable between a COM failure, a WSUS the machine
	// can't reach, and the collection budget running out.
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", wuaSearchScript)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail == "" {
			detail = "no stderr output"
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("windows update search: %w (search did not finish in time: %v)", err, ctx.Err())
		}
		return nil, fmt.Errorf("windows update search: %w: %s", err, detail)
	}
	return decodeWUASearch(stdout.Bytes())
}

// patchProgress is how applyPatches reports stages back to the caller:
// stage is a taxonomy state ("downloading", "installing", "waiting"),
// detail a short human line. Retries carry the attempt number so the
// console can say "installing – retry 2".
type patchProgress func(stage, detail string, attempt int)

// patchApplyResult is what one apply run produced.
type patchApplyResult struct {
	Output         string
	RebootRequired bool
	Attempts       int
	// Notes are what the job skipped and why (an unreachable repository, a
	// held package, an update apt cannot resolve), shown above the output.
	Notes []string
	// Failed names updates this job tried and could not install, so the
	// check afterwards does not mistake one still listed with a restart
	// flag (every macOS update) for one installed and awaiting a restart.
	Failed []string
	// Skipped names updates the job left alone on purpose (macOS itself on
	// Apple Silicon, which needs a password); they are not held against it.
	// PrepareForUser are the macOS updates among them that nobody else will
	// install (no MDM to hand them to): the agent downloads them and asks the
	// person at the Mac to install them (prepareMacOSUpdate).
	PrepareForUser []macUpdate
	Skipped        []string
	// Installed names updates the installer itself reported as installed
	// (Windows result code 2 or 3). Windows keeps listing some of them as
	// pending until a restart (.NET, the Defender platform), so the check
	// afterwards must not read "still listed" as "not installed".
	Installed []string
	// Superseded maps a selected Windows update that was no longer offered
	// to the newer version of it that was (windowsSupersededBy). The job
	// does not install the newer one, and does not count the older one as
	// installed either.
	Superseded map[string]string
}

// leftOut records the selected updates that are not offered any more: removed
// or updated by somebody since they were listed.
func (r *patchApplyResult) leftOut(gone []string) {
	r.Skipped = append(r.Skipped, gone...)
	r.Notes = append(r.Notes, "Left out, no update is offered here any more: "+strings.Join(gone, ", "))
}

// onlyInstalled leaves out the names of packages removed since they were
// listed: apk and pkg do nothing at all when they do not know one of them.
func (r *patchApplyResult) onlyInstalled(names []string, installed map[string]bool) []string {
	var keep, gone []string
	for _, n := range names {
		if installed[n] {
			keep = append(keep, n)
		} else {
			gone = append(gone, n)
		}
	}
	if len(gone) > 0 {
		r.leftOut(gone)
	}
	return keep
}

// applyPatches installs pending OS updates: every one when names is
// empty, only the named ones otherwise (the server's patch lists decide).
// It is staged the way it happens -- download, then install --
// and says whether a reboot is outstanding afterwards. See
// proto.AgentCommand's doc comment for why this fixed, agent-constructed
// command is safe to expose over the command channel.
// opts carries the rest of the command: whether the server hands macOS
// updates to an MDM after this job, and the Windows opt-ins.
func applyPatches(ctx context.Context, nc *gonats.Conn, agentID string, names []string, opts patchApplyOptions, report patchProgress) (patchApplyResult, error) {
	if report == nil {
		report = func(string, string, int) {}
	}
	switch runtime.GOOS {
	case "linux":
		return applyPatchesLinuxWithApps(ctx, nc, agentID, names, report)
	case "darwin":
		return applyPatchesDarwin(ctx, names, opts.ViaMDM, report)
	case "freebsd":
		return applyPatchesFreeBSD(ctx, names, report)
	case "windows":
		return applyPatchesWindows(ctx, names, opts, report)
	default:
		return patchApplyResult{}, fmt.Errorf("apply_patches not supported on %s", runtime.GOOS)
	}
}

// packageManagerBusy recognises the "another process holds the lock"
// failures every package manager has: apt's dpkg lock, dnf's metadata
// lock, an unattended-upgrades run in progress. Those are worth waiting
// out rather than failing the deployment.
func packageManagerBusy(out string) bool {
	l := strings.ToLower(out)
	return strings.Contains(l, "could not get lock") || strings.Contains(l, "unable to acquire the dpkg frontend lock") ||
		strings.Contains(l, "waiting for cache lock") || strings.Contains(l, "another app is currently holding") ||
		strings.Contains(l, "is another process using it") || strings.Contains(l, "unable to lock database") ||
		strings.Contains(l, "system management is locked") ||
		strings.Contains(l, "lock on a database, it is locked by another process") || // FreeBSD's pkg
		strings.Contains(l, "can't create transaction lock") // rpm
}

// runWithLockRetry runs one package-manager step, retrying a few times
// when the failure is a held lock. It reports "waiting" while it waits.
func runWithLockRetry(ctx context.Context, stage string, report patchProgress, attempt *int, run func() (string, error)) (string, error) {
	const tries = 4
	var out string
	var err error
	for i := 1; i <= tries; i++ {
		*attempt = i
		out, err = run()
		if err == nil || !packageManagerBusy(out) || i == tries {
			return out, err
		}
		report("waiting", "Package manager is busy; retrying in 90 seconds", i)
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(90 * time.Second):
		}
		report(stage, "", i+1)
	}
	return out, err
}

func applyPatchesLinux(ctx context.Context, nc *gonats.Conn, agentID string, names []string, report patchProgress) (patchApplyResult, error) {
	if inHAOSAddon() {
		return patchApplyResult{}, fmt.Errorf("Home Assistant OS updates install from Home Assistant (Settings → System → Updates), not from the agent")
	}
	var res patchApplyResult
	var buf bytes.Buffer
	step := func(stage string, cmd func() *exec.Cmd) error {
		report(stage, "", res.Attempts)
		out, err := runWithLockRetry(ctx, stage, report, &res.Attempts, func() (string, error) {
			c := inEnglish(cmd())
			c.Env = append(c.Environ(), "DEBIAN_FRONTEND=noninteractive")
			return combinedOutput(c)
		})
		buf.WriteString(out)
		return err
	}
	if aptPresent() {
		override, err := fetchPatchListOverride(ctx, nc, agentID, true)
		if err != nil {
			return res, err
		}
		var scopeArgs []string
		if override.OSFamily == "apt" && len(override.Repos) > 0 {
			sourceFile, err := writeSourcesTempFile(override.Repos)
			if err != nil {
				return res, err
			}
			defer os.Remove(sourceFile)
			scopeArgs = []string{"-o", "Dir::Etc::sourcelist=" + sourceFile, "-o", "Dir::Etc::sourceparts=/dev/null"}
		}
		// Selective installs use install --only-upgrade so a name that is
		// not installed is never pulled in as a new package; --no-remove
		// makes apt stop rather than remove anything to make room.
		upgradeArgs := func(extra ...string) []string {
			if len(names) > 0 {
				return append(append(append(aptYes(), extra...), "install", "--only-upgrade", "--no-remove"), append(names, scopeArgs...)...)
			}
			return append(append(aptYes(), extra...), append([]string{"upgrade"}, scopeArgs...)...)
		}
		if len(names) > 0 {
			held := aptHeld(ctx)
			var keep, skipped []string
			for _, n := range names {
				if held[n] {
					skipped = append(skipped, n)
				} else {
					keep = append(keep, n)
				}
			}
			if len(skipped) > 0 {
				res.Skipped = append(res.Skipped, skipped...)
				res.Notes = append(res.Notes, "Skipped held package(s): "+strings.Join(skipped, ", "))
			}
			if len(keep) == 0 {
				// An empty list means "everything" below, never "nothing".
				return res, nil
			}
			names = keep
		}
		updateFrom := buf.Len()
		if err := step("downloading", func() *exec.Cmd {
			return exec.CommandContext(ctx, "apt-get", append([]string{"update"}, scopeArgs...)...)
		}); err != nil {
			// One dead third-party repository (a vendor that has not
			// published for this release yet) fails the whole update. The
			// lists of every repository that answered are fresh, so carry on
			// with those rather than leave the OS unpatched.
			out := buf.String()[updateFrom:]
			broken := parseAptUpdateErrors(out)
			if ctx.Err() != nil || packageManagerBusy(out) || len(broken) == 0 || !aptUpdateReachedAny(out) {
				res.Output = buf.String()
				return res, fmt.Errorf("apt-get update: %w", err)
			}
			res.Notes = append(res.Notes, "Some repositories could not be refreshed; installed what the others offer:\n  "+strings.Join(broken, "\n  "))
		}
		// leaveOutPhased is asked wherever packages are installed by name, which
		// apt takes as an order to ignore the phasing.
		leaveOutPhased := func(pkgs []string) []string {
			phased := aptPhased(ctx, pkgs, scopeArgs)
			var keep, skipped []string
			for _, n := range pkgs {
				if phased[n] {
					skipped = append(skipped, n)
				} else {
					keep = append(keep, n)
				}
			}
			if len(skipped) > 0 {
				res.Skipped = append(res.Skipped, skipped...)
				res.Notes = append(res.Notes, "Left alone, Ubuntu is still phasing in the update and has not reached this endpoint: "+strings.Join(skipped, ", "))
			}
			return keep
		}
		if len(names) > 0 {
			if names = leaveOutPhased(names); len(names) == 0 {
				res.Output = buf.String()
				return res, nil // not "everything", as above
			}
		}
		if err := step("downloading", func() *exec.Cmd { return exec.CommandContext(ctx, "apt-get", upgradeArgs("-d")...) }); err != nil {
			res.Output = buf.String()
			return res, fmt.Errorf("apt-get download: %w", err)
		}
		before := buf.Len()
		err = step("installing", func() *exec.Cmd { return exec.CommandContext(ctx, "apt-get", upgradeArgs()...) })
		// "apt-get upgrade" never installs a package that is new to the
		// machine, so any update needing one -- every kernel, pve-firewall
		// -- is "kept back" and the run still exits 0 having done nothing
		// for it. Those are installed by name, which may add the new
		// dependencies but, with --no-remove, never takes anything away.
		kept := parseAptKeptBack(buf.String()[before:])
		if held := aptHeld(ctx); len(held) > 0 {
			kept = slices.DeleteFunc(kept, func(n string) bool { return held[n] })
		}
		if err == nil && len(names) == 0 {
			kept = leaveOutPhased(kept)
		}
		if err == nil && len(names) == 0 && len(kept) > 0 {
			install := func(pkgs []string) error {
				from := buf.Len()
				err := step("installing", func() *exec.Cmd {
					return exec.CommandContext(ctx, "apt-get", append(append(append(aptYes(), "install", "--only-upgrade", "--no-remove"), pkgs...), scopeArgs...)...)
				})
				if err == nil || ctx.Err() != nil || !strings.Contains(buf.String()[from:], "remove is disabled") {
					return err
				}
				// A library whose soname changed (libcamera0.7 to
				// libcamera0.8) ships under a new package name, and apt
				// must remove the old one to upgrade what uses it. Allow
				// that removal, and only that: a dry run must show every
				// package it removes replaced by a new one of the same
				// library.
				sim, serr := exec.CommandContext(ctx, "apt-get", append(append([]string{"-s", "install", "--only-upgrade"}, pkgs...), scopeArgs...)...).CombinedOutput()
				if serr != nil {
					return err
				}
				removed := aptLibraryTransitions(string(sim))
				if removed == nil {
					return err
				}
				buf.WriteString("\nReplacing old library package(s) " + strings.Join(removed, " ") + " with their new version\n")
				if err = step("installing", func() *exec.Cmd {
					return exec.CommandContext(ctx, "apt-get", append(append(append(aptYes(), "install", "--only-upgrade"), pkgs...), scopeArgs...)...)
				}); err == nil {
					res.Notes = append(res.Notes, "Removed "+strings.Join(removed, ", ")+", replaced by a newer version of the same library")
				}
				return err
			}
			from := buf.Len()
			buf.WriteString("\nInstalling the updates apt upgrade kept back: " + strings.Join(kept, " ") + "\n")
			if kerr := install(kept); kerr != nil && ctx.Err() == nil {
				// apt resolves a command line as a whole, so one package it
				// cannot satisfy (a newer build from another suite that needs
				// a newer libstdc++) blocks the rest. Try each on its own.
				// What still fails stays pending, and the check after the job
				// reports it; the updates that did install stand.
				if len(kept) == 1 {
					res.Notes = append(res.Notes, "Could not install "+kept[0]+": "+aptUnmetReason(buf.String()[from:]))
				} else {
					for _, k := range kept {
						from := buf.Len()
						buf.WriteString("\nInstalling " + k + " on its own\n")
						if install([]string{k}) != nil {
							res.Notes = append(res.Notes, "Could not install "+k+": "+aptUnmetReason(buf.String()[from:]))
						}
					}
				}
			} else if kerr != nil {
				err = kerr
			}
		}
		// Even a failed run may have upgraded some packages, so the
		// restart pass runs either way.
		report("installing", "restarting services that still run a replaced binary", res.Attempts)
		buf.WriteString(restartStaleServices(ctx).summary())
		res.Output = buf.String()
		res.RebootRequired = aptRebootRequired(res.Output)
		return res, err
	}
	if apkPresent() {
		// Alpine: refresh the index, then upgrade everything or only the
		// named packages (apk upgrade never installs a package that is not
		// there already).
		if len(names) > 0 {
			raw, err := os.ReadFile(apkInstalledDB)
			if err != nil {
				return res, err
			}
			installed := map[string]bool{}
			for _, p := range parseApkInstalled(string(raw)) {
				installed[p.Name] = true
			}
			if names = res.onlyInstalled(names, installed); len(names) == 0 {
				return res, nil // not "everything"
			}
		}
		uctx, cancel := context.WithTimeout(ctx, apkUpdateTimeout)
		err := step("downloading", func() *exec.Cmd { return exec.CommandContext(uctx, "apk", "update", "--no-progress") })
		cancel()
		if err != nil {
			res.Output = buf.String()
			return res, fmt.Errorf("apk update: %w", err)
		}
		err = step("installing", func() *exec.Cmd {
			return exec.CommandContext(ctx, "apk", append([]string{"upgrade", "--no-progress"}, names...)...)
		})
		res.Output = buf.String()
		res.RebootRequired = apkKernelReplaced()
		return res, err
	}
	if pacmanPresent() {
		pending, err := collectPatchesPacman(ctx)
		if err != nil {
			return res, err
		}
		if why := pacmanUpgradeRefusal(names, pending); why != "" {
			return res, errors.New(why)
		}
		// -Syu refreshes and upgrades in one transaction, the only way Arch
		// supports. The keyring goes first so packages signed by a new key
		// verify, which is the one partial upgrade Arch recommends.
		err = step("installing", func() *exec.Cmd {
			return exec.CommandContext(ctx, "pacman", "-Sy", "--needed", "--noconfirm", "archlinux-keyring")
		})
		if err == nil {
			err = step("installing", func() *exec.Cmd { return exec.CommandContext(ctx, "pacman", "-Su", "--noconfirm") })
		}
		res.Output = buf.String()
		for _, p := range pending {
			res.RebootRequired = res.RebootRequired || p.RestartRequired
		}
		return res, err
	}
	if zypperPresent() {
		err := applyPatchesZypper(ctx, names, &res, step)
		report("installing", "restarting services that still run a replaced binary", res.Attempts)
		buf.WriteString(restartStaleServices(ctx).summary())
		res.Output = buf.String()
		return res, err
	}
	mgr, err := exec.LookPath("dnf")
	verb := "upgrade"
	if err != nil {
		mgr, err = exec.LookPath("yum")
		verb = "update"
	}
	if err != nil {
		return res, fmt.Errorf("no supported package manager found (tried apt-get, dnf, yum, zypper, apk, pacman)")
	}
	override, err := fetchPatchListOverride(ctx, nc, agentID, true)
	if err != nil {
		return res, err
	}
	args := func(extra ...string) []string {
		// Options of the command go after it: dnf 5 refuses them before.
		a := append([]string{"-y", verb}, extra...)
		if override.OSFamily == "dnf" && len(override.Repos) > 0 {
			a = append(a, "--disablerepo=*")
			for _, r := range override.Repos {
				a = append(a, "--enablerepo="+r)
			}
		}
		return append(a, names...)
	}
	if err := step("downloading", func() *exec.Cmd { return exec.CommandContext(ctx, mgr, args("--downloadonly")...) }); err != nil {
		res.Output = buf.String()
		return res, fmt.Errorf("%s download: %w", mgr, err)
	}
	err = step("installing", func() *exec.Cmd { return exec.CommandContext(ctx, mgr, args()...) })
	report("installing", "restarting services that still run a replaced binary", res.Attempts)
	buf.WriteString(restartStaleServices(ctx).summary())
	res.Output = buf.String()
	res.RebootRequired = dnfRebootRequired(ctx, mgr)
	return res, err
}

// rebootRequiredFile is where Debian's packages ask for a restart.
var rebootRequiredFile = "/var/run/reboot-required"

// aptKernelSetUp is dpkg finishing the installation of a kernel, by the names
// of Debian and Ubuntu, Proxmox and Raspberry Pi OS. linux-image-amd64 and the
// like only point to one.
var aptKernelSetUp = regexp.MustCompile(`(?m)^Setting up (?:linux-image-(?:unsigned-|rpi-)?[0-9]|(?:proxmox|pve)-kernel-[0-9]|raspberrypi-kernel[ :])`)

// aptRebootRequired goes by the file, and by the kernels this run set up: the
// file is written by update-notifier or unattended-upgrades, and Proxmox and a
// minimal Debian have neither.
func aptRebootRequired(output string) bool {
	if _, err := os.Stat(rebootRequiredFile); err == nil {
		return true
	}
	return aptKernelSetUp.MatchString(output)
}

// dnfRebootRequired asks whether something was updated that only a restart
// puts to use, such as the kernel. The needs-restarting program (yum-utils)
// exits 1 for yes. Fedora and RHEL do not install it by default; there the dnf
// command of the same name answers, from a plugin that mostly is installed.
// dnf exits 1 for its own failures as well, so its answer is read instead. When
// neither can say, no restart is reported rather than guessed.
func dnfRebootRequired(ctx context.Context, mgr string) bool {
	if nr, err := exec.LookPath("needs-restarting"); err == nil {
		var exit *exec.ExitError
		return errors.As(exec.CommandContext(ctx, nr, "-r").Run(), &exit) && exit.ExitCode() == 1
	}
	// It may refresh the repository data first.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	out, _ := inEnglish(exec.CommandContext(ctx, mgr, "needs-restarting", "-r")).Output()
	return bytes.Contains(out, []byte("Reboot is required"))
}

// applyPatchesDarwin downloads then installs. softwareupdate reports
// updates by label ("* Label: macOS Sonoma 14.5-23F79"); the collector
// keeps that whole line as the name, so the label is recovered here.
func applyPatchesDarwin(ctx context.Context, names []string, viaMDM bool, report patchProgress) (patchApplyResult, error) {
	var res patchApplyResult
	// The console selects by what it shows: the title since 0.57.8, the
	// label (with its "Label:" prefix) before. Both are mapped back to the
	// label softwareupdate installs by.
	// The list has to be read for that: softwareupdate calls it a success to
	// be asked for something it does not know, and the job would too.
	var labels, gone []string
	listed, err := listSoftwareUpdates(ctx)
	if err != nil {
		return res, err
	}
	for _, n := range names {
		n = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(n), "Label:"))
		if n == "" {
			continue
		}
		offered := false
		// Apple offers several versions of one thing under the same title.
		for _, u := range listed {
			if u.Label != n && u.Name != n {
				continue
			}
			offered = true
			if !slices.Contains(labels, u.Label) {
				labels = append(labels, u.Label)
			}
		}
		if !offered {
			gone = append(gone, n)
		}
	}
	if len(gone) > 0 {
		res.leftOut(gone)
		if len(labels) == 0 {
			return res, nil // not "everything"
		}
	}
	titles := map[string]string{}
	osUpdate := map[string]bool{}
	note := func(u macUpdate) {
		titles[u.Label] = u.Name
		osUpdate[u.Label] = u.RestartRequired && strings.HasPrefix(u.Name, "macOS")
	}
	all := len(labels) == 0
	for _, u := range listed {
		note(u)
		if all {
			labels = append(labels, u.Label)
		}
	}
	// On Apple Silicon softwareupdate installs macOS itself only with the
	// password of a user who owns the disk. Without one it downloads the
	// whole update (4-12 GB) and then fails, so skip it and say why.
	if runtime.GOARCH == "arm64" {
		labels = slices.DeleteFunc(labels, func(l string) bool {
			if !osUpdate[l] {
				return false
			}
			res.Skipped = append(res.Skipped, titles[l])
			if viaMDM {
				res.Notes = append(res.Notes, "Left "+titles[l]+" to the MDM: on Apple Silicon macOS installs only with a password the agent does not have; "+
					"the server asks the MDM to install it once this job is done.")
				return true
			}
			res.PrepareForUser = append(res.PrepareForUser, macUpdate{Label: l, PatchInfo: proto.PatchInfo{Name: titles[l]}})
			res.Notes = append(res.Notes, "Left "+titles[l]+" to the person at the Mac: on Apple Silicon macOS installs only with the password of a user who owns the disk, "+
				"which the agent does not have. The agent tries to download it first, then asks them to install it.")
			return true
		})
	}
	// One update at a time: softwareupdate stops at the first failure, so
	// a macOS update that needs a password (every one on Apple Silicon,
	// where the agent has none to give) also kept Safari from installing.
	res.Attempts = 1
	var failed []string
	var buf strings.Builder
	for _, label := range labels {
		title := titles[label]
		if title == "" {
			title = label
		}
		report("installing", title, 1)
		out, err := exec.CommandContext(ctx, "softwareupdate", "-i", label).CombinedOutput()
		buf.WriteString(withoutProgress(string(out)))
		if err == nil {
			if strings.Contains(strings.ToLower(string(out)), "restart") {
				res.RebootRequired = true
			}
			continue
		}
		failed = append(failed, title)
		res.Failed = append(res.Failed, title)
		if strings.Contains(string(out), "Failed to authenticate") {
			res.Notes = append(res.Notes, "Could not install "+title+": macOS asks for the password of a user who owns the disk, "+
				"and the agent has none to give. Install it from System Settings → General → Software Update.")
		} else {
			res.Notes = append(res.Notes, "Could not install "+title+": "+lastLine(string(out), err))
		}
	}
	res.Output = buf.String()
	if len(failed) > 0 {
		return res, fmt.Errorf("%d update(s) could not be installed: %s", len(failed), strings.Join(failed, ", "))
	}
	// Skipped macOS updates are not a failed job: everything the agent can
	// install went in, and the notes and the check afterwards say what is
	// left for the user to install.
	return res, nil
}

// withoutProgress drops softwareupdate's "Downloading: 41.00%" lines,
// thousands of them for a macOS update, which buried the one line that
// said why it failed.
func withoutProgress(out string) string {
	var b strings.Builder
	for _, line := range strings.Split(out, "\n") {
		if t := strings.TrimSpace(line); strings.HasPrefix(t, "Downloading: ") && strings.HasSuffix(t, "%") {
			continue
		}
		b.WriteString(line + "\n")
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func lastLine(out string, err error) string {
	lines := strings.Split(strings.TrimSpace(withoutProgress(out)), "\n")
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		return l
	}
	return err.Error()
}

// applyPatchesWindows uses the Windows Update Agent COM API. The selection
// travels as base64 JSON so titles with quotes or brackets cannot break
// the script, and STAGE lines on stdout drive the progress report.
//
// The job always names what it installs. Drivers and feature updates are
// left out unless the command opted in (windowsSelection), so the list is
// read first: an empty selection would have the script install whatever
// it finds, drivers and Windows upgrades included. Not knowing what is
// pending, the job does not guess.
func applyPatchesWindows(ctx context.Context, names []string, opts patchApplyOptions, report patchProgress) (patchApplyResult, error) {
	var res patchApplyResult
	res.Attempts = 1
	report("downloading", "listing pending updates", 1)
	pending, err := collectPatchesWindows(ctx)
	if err != nil {
		return res, fmt.Errorf("could not list pending updates, so could not leave out drivers and feature updates: %w", err)
	}
	install, eula, skipped, notes := windowsSelection(pending, names, opts)
	res.Skipped, res.Notes = skipped, notes
	res.Superseded = windowsSupersededBy(pending, install)
	if len(install) == 0 {
		res.Output = "no pending updates selected"
		return res, nil
	}
	script := windowsInstallScript(install, eula)
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return res, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return res, err
	}
	started := time.Now()
	var out bytes.Buffer
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		line := sc.Text()
		out.WriteString(line + "\n")
		switch {
		case strings.HasPrefix(line, "STAGE "):
			report(strings.TrimPrefix(line, "STAGE "), "", 1)
		case strings.HasPrefix(line, "STEP "):
			if stage, detail, ok := parsePatchStep(line); ok {
				report(stage, detail, 1)
			}
		case line == "REBOOT_REQUIRED":
			res.RebootRequired = true
		default:
			if title, ok := parseWindowsInstalled(line); ok {
				res.Installed = append(res.Installed, title)
			} else if title, code, ok := windowsFailure(line); ok {
				res.Failed = append(res.Failed, title)
				res.Notes = append(res.Notes, describeWindowsFailure(title, code))
				if _, v := featureTarget(title); v != "" {
					if d := setupDiagnosis(started); d != "" {
						res.Notes = append(res.Notes, d)
					}
				}
			}
		}
	}
	err = cmd.Wait()
	res.Output = out.String() + stderr.String()
	return res, err
}

// windowsInstallScript installs the pending updates with these titles.
func windowsInstallScript(install, eula []string) string {
	return psUTF8Output + psStringList("sel", install) + psStringList("eula", eula) + `
if ($sel.Count -eq 0) { Write-Output "no pending updates selected"; exit 0 }
$s = New-Object -ComObject Microsoft.Update.Session
$searcher = $s.CreateUpdateSearcher()
$result = $searcher.Search("IsInstalled=0 and IsHidden=0")
$wanted = New-Object -ComObject Microsoft.Update.UpdateColl
foreach ($u in $result.Updates) {
  if ($sel -contains $u.Title) {
    # A feature update or driver an administrator opted in to may carry
    # licence terms; without accepting them its install fails.
    if (($eula -contains $u.Title) -and -not $u.EulaAccepted) { $u.AcceptEula() }
    $wanted.Add($u) | Out-Null
  }
}
# Not an error by itself: an update can install on its own between the
# listing and now (Defender's definitions do). The check afterwards says
# whether the selection is still pending.
if ($wanted.Count -eq 0) { Write-Output ("none of the " + $sel.Count + " selected update(s) is offered by Windows Update now"); exit 0 }
# One update at a time, so the person at the computer (Self Service) and
# the console see "3 of 7: <title>" rather than one long silence.
$n = $wanted.Count; $i = 0; $late = @{}
foreach ($u in $wanted) {
  $i++; Write-Output ("STEP downloading " + $i + " " + $n + " " + $u.Title)
  $one = New-Object -ComObject Microsoft.Update.UpdateColl; $one.Add($u) | Out-Null
  $d = $s.CreateUpdateDownloader(); $d.Updates = $one; $dr = $d.Download()
  try { if ($dr.ResultCode -ne 2) { $late[$i] = ", error 0x{0:X8}" -f [int]$dr.GetUpdateResult(0).HResult } } catch {}
}
$ok = $true; $reboot = $false; $i = 0
foreach ($u in $wanted) {
  $i++
  if (-not $u.IsDownloaded) { Write-Output ("not downloaded: " + $u.Title + $late[$i]); $ok = $false; continue }
  Write-Output ("STEP installing " + $i + " " + $n + " " + $u.Title)
  $one = New-Object -ComObject Microsoft.Update.UpdateColl; $one.Add($u) | Out-Null
  $inst = $s.CreateUpdateInstaller(); $inst.Updates = $one
  $r = $inst.Install()
  $why = ""
  if ($r.ResultCode -ne 2) { try { $why = ", error 0x{0:X8}" -f [int]$r.GetUpdateResult(0).HResult } catch {} }
  Write-Output ("installed " + $u.Title + ": result code " + $r.ResultCode + ", reboot required: " + $r.RebootRequired + $why)
  if ($r.RebootRequired) { $reboot = $true }
  if ($r.ResultCode -ne 2) { $ok = $false }
}
if ($reboot) { Write-Output "REBOOT_REQUIRED" }
if (-not $ok) { exit 1 }`
}

// psUTF8Output makes Windows PowerShell print UTF-8. It prints in the
// console's code page otherwise, where the u umlaut in a German update's title
// is not a character here: the title then matches no update when it is to be
// installed.
const psUTF8Output = `
try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false) } catch {}
`

// psStringList is PowerShell that sets $name to the given strings as an
// array. They travel as base64 JSON, so titles with quotes or brackets
// cannot break the script.
//
// Windows PowerShell 5.1, the one every Windows ships, writes a JSON array
// from ConvertFrom-Json as one object, so wrapping the call in @() gives an
// array holding the array, and -contains never matched a title: from 1.7.0
// every Windows patch job installed nothing and said so as "no pending
// updates selected". foreach enumerates the array in 5.1 and in 7 alike,
// and [string] keeps each element a plain string.
func psStringList(name string, items []string) string {
	if items == nil {
		items = []string{}
	}
	raw, _ := json.Marshal(items)
	return "$" + name + " = @()\n" +
		"foreach ($x in (ConvertFrom-Json ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(\"" +
		base64.StdEncoding.EncodeToString(raw) + "\"))))) { if ($null -ne $x) { $" + name + " += [string]$x } }\n"
}

// parseWindowsInstalled reads "installed <title>: result code <n>, ..."
// and returns the title when the code is 2 (succeeded) or 3 (succeeded
// with errors). The last ": result code " splits it, since a title may
// carry colons of its own.
func parseWindowsInstalled(line string) (string, bool) {
	if !strings.HasPrefix(line, "installed ") {
		return "", false
	}
	i := strings.LastIndex(line, ": result code ")
	if i < 0 {
		return "", false
	}
	code, _, _ := strings.Cut(line[i+len(": result code "):], ",")
	if c := strings.TrimSpace(code); c != "2" && c != "3" {
		return "", false
	}
	return line[len("installed "):i], true
}

// parsePatchStep reads "STEP <stage> <i> <n> <title>" from the Windows
// script into the stage and "i of n: title", the form the Self Service
// window turns into a progress bar.
func parsePatchStep(line string) (stage, detail string, ok bool) {
	f := strings.SplitN(strings.TrimPrefix(line, "STEP "), " ", 4)
	if len(f) < 3 {
		return "", "", false
	}
	i, e1 := strconv.Atoi(f[1])
	n, e2 := strconv.Atoi(f[2])
	if e1 != nil || e2 != nil || i < 1 || n < i {
		return "", "", false
	}
	detail = fmt.Sprintf("%d of %d", i, n)
	if len(f) == 4 && strings.TrimSpace(f[3]) != "" {
		detail += ": " + strings.TrimSpace(f[3])
	}
	return f[0], detail, true
}

// aptYes starts the arguments of an apt-get that changes packages: no
// questions, neither apt's own nor dpkg's about a configuration file somebody
// edited. -y does not answer that one, and dpkg, finding nobody to ask, left
// the package half installed. The edited file stays; the new one is put beside
// it as .dpkg-dist, and a file nobody edited is updated.
func aptYes() []string {
	return []string{"-y", "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
}

// parseAptKeptBack lists the packages apt-get reported as "kept back":
//
//	The following packages have been kept back:
//	  linux-image-rpi-2712 pve-firewall
func parseAptKeptBack(out string) []string {
	return parseAptPackageList(out, "The following packages have been kept back")
}

// parseAptPackageList lists the package names in the indented block apt
// prints under a header such as "The following packages will be REMOVED".
// Architecture qualifiers and the "*" apt adds to purged packages are
// dropped.
func parseAptPackageList(out, header string) []string {
	var kept []string
	in := false
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, header) {
			in = true
			continue
		}
		if in {
			if !strings.HasPrefix(line, " ") {
				in = false
				continue
			}
			for _, f := range strings.Fields(line) {
				f = strings.TrimSuffix(strings.SplitN(f, ":", 2)[0], "*")
				if !slices.Contains(kept, f) {
					kept = append(kept, f)
				}
			}
		}
	}
	return kept
}

// aptLibraryTransitions reads a simulated install and returns the
// packages it removes when every one is a library replaced, in the same
// transaction, by a new package of the same library under its new soname
// (libcamera0.7 by libcamera0.8, libssl3 by libssl3t64). Any other
// removal returns nil, and the install stays refused.
func aptLibraryTransitions(sim string) []string {
	removed := parseAptPackageList(sim, "The following packages will be REMOVED")
	if len(removed) == 0 {
		return nil
	}
	added := parseAptPackageList(sim, "The following NEW packages will be installed")
	for _, r := range removed {
		stem := aptLibraryStem(r)
		if stem == "" || !slices.ContainsFunc(added, func(a string) bool { return a != r && aptLibraryStem(a) == stem }) {
			return nil
		}
	}
	return removed
}

// aptLibraryStem is a library package's name without its soname version
// ("libcamera0.7" -> "libcamera"), or "" for a package that is not a
// versioned library and so is never removed as part of a transition.
func aptLibraryStem(name string) string {
	if !strings.HasPrefix(name, "lib") {
		return ""
	}
	stem := strings.TrimRight(strings.TrimSuffix(name, "t64"), "0123456789.-")
	if stem == name || len(stem) <= len("lib") || !strings.ContainsAny(name[len(stem):], "0123456789") {
		return ""
	}
	return stem
}

// aptHeld lists the packages held with apt-mark hold. A failure reads as
// no holds, and apt itself still refuses to change a held package.
func aptHeld(ctx context.Context) map[string]bool {
	out, err := exec.CommandContext(ctx, "apt-mark", "showhold").Output()
	if err != nil {
		return nil
	}
	held := map[string]bool{}
	for _, f := range strings.Fields(string(out)) {
		held[strings.SplitN(f, ":", 2)[0]] = true
	}
	return held
}

// aptPhased says which of these packages have an update that Ubuntu is still
// phasing in and that has not reached this machine. Ubuntu gives an update to
// a growing share of machines and stops when it breaks some of them; apt
// decides from the machine ID whether this one is included, and tells only by
// what an upgrade would do. So the upgrade is simulated with and without the
// phasing, and what differs is waiting. A failure reads as nothing phased.
func aptPhased(ctx context.Context, names, scopeArgs []string) map[string]bool {
	if len(names) == 0 {
		return nil
	}
	// Two simulations are slow on a small machine. Most have nothing that is
	// being phased in, and the policy says so.
	policy, err := exec.CommandContext(ctx, "apt-cache", append(append([]string{"policy"}, scopeArgs...), names...)...).Output()
	if err != nil || !bytes.Contains(policy, []byte("(phased ")) {
		return nil
	}
	simulate := func(option ...string) (map[string]bool, error) {
		args := append(append([]string{"-s"}, option...), scopeArgs...)
		out, err := exec.CommandContext(ctx, "apt-get", append(args, "dist-upgrade")...).Output()
		installs := map[string]bool{}
		for _, line := range strings.Split(string(out), "\n") {
			if f := strings.Fields(line); len(f) > 1 && f[0] == "Inst" {
				installs[strings.SplitN(f[1], ":", 2)[0]] = true
			}
		}
		return installs, err
	}
	phased, err := simulate("-o", "APT::Get::Always-Include-Phased-Updates=true")
	if err != nil {
		return nil
	}
	now, err := simulate()
	if err != nil {
		return nil
	}
	for n := range now {
		delete(phased, n)
	}
	return phased
}

// parseAptUpdateErrors returns apt-get update's error lines, without the
// generic "some index files failed" summary that follows the real ones.
func parseAptUpdateErrors(out string) []string {
	var errs []string
	for _, line := range strings.Split(out, "\n") {
		msg, ok := strings.CutPrefix(strings.TrimSpace(line), "E: ")
		if !ok || strings.HasPrefix(msg, "Some index files failed to download") {
			continue
		}
		if !slices.Contains(errs, msg) {
			errs = append(errs, msg)
		}
	}
	return errs
}

// aptUpdateReachedAny says whether any repository answered, so a machine
// with no network still fails the job rather than install from old lists.
func aptUpdateReachedAny(out string) bool {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "Hit:") || strings.HasPrefix(line, "Get:") {
			return true
		}
	}
	return false
}

// aptUnmetReason picks the line that says why a failed install failed:
// the first unmet dependency, else the first error.
func aptUnmetReason(out string) string {
	lines := strings.Split(out, "\n")
	for _, line := range lines {
		if i := strings.Index(line, "Depends: "); i >= 0 {
			return strings.TrimSpace(line[i:])
		}
	}
	for _, line := range lines {
		if msg, ok := strings.CutPrefix(line, "E: "); ok {
			return msg
		}
	}
	return "apt could not resolve it"
}

// listsUntilRestart says whether an update installed there stays on the list
// until the restart that finishes it. A package manager drops it at once, a
// kernel too: one still listed was held back, by a pin for example.
func listsUntilRestart(goos string) bool { return goos == "darwin" || goos == "windows" }

var listedUntilRestart = listsUntilRestart(runtime.GOOS)

// patchesStillPending checks the job's work against the machine: the
// updates it set out to install (by name) that are still reported
// pending afterwards. Split into those waiting only on a restart and the
// rest, which did not install.
func patchesStillPending(targeted []string, after []proto.PatchInfo) (needRestart, notInstalled []string) {
	want := map[string]bool{}
	for _, n := range targeted {
		want[strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(n), "Label:"))] = true
	}
	for _, p := range after {
		if !want[p.Name] {
			continue
		}
		if p.RestartRequired && listedUntilRestart {
			needRestart = append(needRestart, p.Name)
		} else {
			notInstalled = append(notInstalled, p.Name)
		}
	}
	return needRestart, notInstalled
}

// collectPatchesReported is collectPatches for the paths that keep the
// patches sensor current (the sensor loop, the republish after a patch job,
// Rescan now), and it also publishes how the check went as the
// patch_status sensor.
func (a *Agent) collectPatchesReported(ctx context.Context) ([]proto.PatchInfo, error) {
	patches, err := collectPatches(ctx, a.nc, a.agentID)
	a.publishPatchStatus(ctx, err)
	return patches, err
}

// publishPatchStatus reports how a check for pending updates went. ctx is the
// one the check ran with.
func (a *Agent) publishPatchStatus(ctx context.Context, err error) {
	st := proto.PatchStatus{OK: err == nil, CheckedAt: time.Now().UTC(), Holds: collectFeatureHolds()}
	if err != nil {
		st.Error = truncate(err.Error(), 2000)
		st.TimedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
	}
	a.publishSensor(context.WithoutCancel(ctx), proto.SensorPatchStatus, st)
}

// applyPatchesLinuxWithApps applies OS updates, then a community-script app
// update when one is asked for, or pending when everything is. OS updates go
// first: the app's own script installs its dependencies with the package
// manager, against an up-to-date system. An empty list still means every
// OS update, and only a list that names no OS update skips them.
func applyPatchesLinuxWithApps(ctx context.Context, nc *gonats.Conn, agentID string, names []string, report patchProgress) (patchApplyResult, error) {
	osNames, appNames := splitCommunityPatches(names)
	runApp := len(appNames) > 0
	if len(names) == 0 {
		runApp = len(defaultCommunityApps.pending(ctx)) > 0
	}
	var res patchApplyResult
	var err error
	if len(names) == 0 || len(osNames) > 0 {
		res, err = applyPatchesLinux(ctx, nc, agentID, osNames, report)
		if err != nil || !runApp {
			return res, err
		}
	}
	// Some scripts move a major version in steps: Paperless-ngx goes to the
	// last 2.x release and asks to be run again for 3.x. Run it again while
	// each run moves the app forward, as someone at the console would.
	before := defaultCommunityApps.pending(ctx)
	var left []proto.PatchInfo
	for pass := 1; ; pass++ {
		out, aerr := runCommunityUpdate(ctx, report)
		if out != "" {
			res.Output = strings.TrimSpace(res.Output + "\n\n--- community script update ---\n" + out)
		}
		if aerr != nil {
			res.Failed = append(res.Failed, appNames...)
			return res, aerr
		}
		left = defaultCommunityApps.pending(ctx)
		if pass >= communityUpdatePasses || !communityProgressed(before, left) {
			break
		}
		before = left
	}
	// The script's own check decides; report what it left behind, if anything.
	if len(left) > 0 {
		for _, p := range left {
			res.Notes = append(res.Notes, fmt.Sprintf("%s is still at %s after the update (latest %s)", strings.TrimPrefix(p.Name, communityPatchPrefix), p.CurrentVersion, p.NewVersion))
		}
	}
	return res, nil
}
