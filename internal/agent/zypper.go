package agent

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// openSUSE and SUSE Linux Enterprise, through zypper.
//
// Leap and SLES take updates package by package (`zypper update`).
// Tumbleweed is a rolling release: only a whole upgrade to the next snapshot
// (`zypper dup`) is supported there, so a selection is refused as on Arch.

// zypperPresent reports whether this is a SUSE system. Fedora and Debian
// package zypper too, as a tool for building images, so the program alone
// does not say.
func zypperPresent() bool {
	if _, err := exec.LookPath("zypper"); err != nil {
		return false
	}
	return zypperSystem(hostOSRelease())
}

func hostOSRelease() map[string]string {
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if b, err := os.ReadFile(p); err == nil {
			return osReleaseFields(b)
		}
	}
	return nil
}

func zypperSystem(release map[string]string) bool {
	return slices.Contains(strings.Fields(release["ID_LIKE"]), "suse") || strings.HasPrefix(release["ID"], "sle")
}

// zypperRolling is whether the system is upgraded as a whole.
func zypperRolling(release map[string]string) bool {
	return release["ID"] == "opensuse-tumbleweed" || release["ID"] == "opensuse-slowroll" || release["ID"] == "opensuse-microos"
}

func collectPatchesZypper(ctx context.Context) ([]proto.PatchInfo, error) {
	args := []string{"--non-interactive", "--xmlout", "list-updates"}
	if zypperRolling(hostOSRelease()) {
		args = []string{"--non-interactive", "--xmlout", "dist-upgrade", "--dry-run"}
	}
	out, err := inEnglish(exec.CommandContext(ctx, "zypper", args...)).Output()
	code, err := zypperDone(err)
	if err != nil {
		if packageManagerBusy(string(out)) {
			return nil, errors.New("zypper is busy with another operation")
		}
		return nil, fmt.Errorf("zypper: %w%s", err, zypperErrors(out))
	}
	patches, err := parseZypperUpdates(out)
	// With repositories out of reach, what it found is still true; "nothing"
	// is not.
	if err == nil && len(patches) == 0 && code == zypperReposSkipped {
		return nil, fmt.Errorf("zypper could not refresh its repositories%s", zypperErrors(out))
	}
	return patches, err
}

// parseZypperUpdates reads the XML of list-updates, whose updates are
// <update kind="package">, and of a simulated dist-upgrade, whose updates are
// the <solvable>s under <to-upgrade>.
func parseZypperUpdates(out []byte) ([]proto.PatchInfo, error) {
	patches := []proto.PatchInfo{}
	upgrading := false
	d := xml.NewDecoder(bytes.NewReader(out))
	for {
		tok, err := d.Token()
		if err == io.EOF {
			return patches, nil
		}
		if err != nil {
			return nil, fmt.Errorf("read zypper's list of updates: %w", err)
		}
		if end, ok := tok.(xml.EndElement); ok && end.Name.Local == "to-upgrade" {
			upgrading = false
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		at := map[string]string{}
		for _, a := range el.Attr {
			at[a.Name.Local] = a.Value
		}
		switch el.Name.Local {
		case "to-upgrade":
			upgrading = true
			continue
		case "update":
			if at["kind"] != "package" {
				continue
			}
		case "solvable":
			if !upgrading || at["type"] != "package" {
				continue
			}
		default:
			continue
		}
		if at["name"] != "" {
			patches = append(patches, proto.PatchInfo{Name: at["name"], CurrentVersion: at["edition-old"], NewVersion: at["edition"],
				RestartRequired: strings.HasPrefix(at["name"], "kernel-") && !strings.HasPrefix(at["name"], "kernel-firmware") && !strings.HasSuffix(at["name"], "-devel")})
		}
	}
}

// zypperErrors is what zypper's XML says went wrong, to add to an error.
func zypperErrors(out []byte) string {
	var said []string
	d := xml.NewDecoder(bytes.NewReader(out))
	for {
		tok, err := d.Token()
		if err != nil {
			break
		}
		if el, ok := tok.(xml.StartElement); ok && el.Name.Local == "message" && slices.ContainsFunc(el.Attr, func(a xml.Attr) bool { return a.Name.Local == "type" && a.Value == "error" }) {
			var text string
			if d.DecodeElement(&text, &el) == nil && strings.TrimSpace(text) != "" {
				said = append(said, strings.TrimSpace(text))
			}
		}
	}
	if len(said) == 0 {
		return ""
	}
	return ": " + strings.Join(said, " ")
}

// Exit codes of zypper that say something about a run that worked.
const (
	zypperRebootNeeded = 102 // an installed update needs a restart of the system
	zypperRunAgain     = 103 // zypper itself was updated, and there is more
	zypperReposSkipped = 106 // a repository could not be refreshed
	zypperScriptFailed = 107 // everything is installed, a package's script failed
)

// zypperDone splits the exit of a zypper run into what it says about one that
// worked, and an error for one that did not.
func zypperDone(err error) (code int, _ error) {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		switch code = exit.ExitCode(); code {
		case 100, 101, zypperRebootNeeded, zypperRunAgain, zypperReposSkipped, zypperScriptFailed:
			return code, nil
		}
	}
	return 0, err
}

// zypperRefusal says why these updates cannot be installed here, or "".
func zypperRefusal(release map[string]string, mounts string, names []string, pending []proto.PatchInfo) string {
	if rootReadOnly(mounts) {
		return "This system is read-only and updates itself as a whole with transactional-update, which takes effect after a restart. Mustra lists its updates and does not install them."
	}
	if zypperRolling(release) {
		return wholeUpgradeRefusal(firstNonEmpty(release["NAME"], "openSUSE Tumbleweed"), names, pending)
	}
	return ""
}

// rootReadOnly reads /proc/self/mounts, where the last mount on / counts.
func rootReadOnly(mounts string) bool {
	ro := false
	for line := range strings.SplitSeq(mounts, "\n") {
		if f := strings.Fields(line); len(f) > 3 && f[1] == "/" {
			ro = slices.Contains(strings.Split(f[3], ","), "ro")
		}
	}
	return ro
}

// splitOffered parts the names that have a pending update from the others.
func splitOffered(names []string, pending []proto.PatchInfo) (offered, gone []string) {
	for _, n := range names {
		if slices.ContainsFunc(pending, func(p proto.PatchInfo) bool { return p.Name == n }) {
			offered = append(offered, n)
		} else {
			gone = append(gone, n)
		}
	}
	return offered, gone
}

// applyPatchesZypper installs every update, or the named ones. step runs one
// command, and res.Output is left to the caller.
func applyPatchesZypper(ctx context.Context, names []string, res *patchApplyResult, step func(stage string, cmd func() *exec.Cmd) error) error {
	release := hostOSRelease()
	rolling := zypperRolling(release)
	var pending []proto.PatchInfo
	if len(names) > 0 {
		var err error
		if pending, err = collectPatchesZypper(ctx); err != nil {
			return err
		}
	}
	mounts, _ := os.ReadFile("/proc/self/mounts")
	if why := zypperRefusal(release, string(mounts), names, pending); why != "" {
		return errors.New(why)
	}
	if len(names) > 0 {
		// One name that zypper does not know, of a package removed since it
		// was listed, fails the whole run.
		var gone []string
		names, gone = splitOffered(names, pending)
		if len(gone) > 0 {
			res.leftOut(gone)
		}
		if len(names) == 0 {
			return nil // not "everything"
		}
	}
	run := func(stage string, extra ...string) (int, error) {
		args := []string{"--non-interactive", "update", "--auto-agree-with-licenses"}
		if rolling {
			args[1] = "dist-upgrade"
		}
		args = append(args, extra...)
		if !rolling {
			args = append(args, names...)
		}
		return zypperDone(step(stage, func() *exec.Cmd { return exec.CommandContext(ctx, "zypper", args...) }))
	}
	code, err := run("downloading", "--download-only")
	if err != nil {
		return fmt.Errorf("zypper download: %w", err)
	}
	if code == zypperReposSkipped {
		res.Notes = append(res.Notes, "Some repositories could not be refreshed; installed what the others offer")
	}
	code, err = run("installing")
	if err == nil && code == zypperRunAgain {
		code, err = run("installing")
	}
	if code == zypperScriptFailed {
		res.Notes = append(res.Notes, "The updates are installed, but the script of a package failed; see the output")
	}
	// Even a failed run may have replaced the kernel. zypper answers this one
	// with the same exit code.
	reboot, _ := zypperDone(inEnglish(exec.CommandContext(ctx, "zypper", "--non-interactive", "needs-rebooting")).Run())
	res.RebootRequired = code == zypperRebootNeeded || reboot == zypperRebootNeeded
	return err
}
