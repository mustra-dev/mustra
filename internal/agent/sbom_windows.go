//go:build windows

package agent

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// sbomDefaultRoots: the program folders and user profiles of the system
// drive, where Windows software and its runtimes live.
func sbomDefaultRoots() []string {
	var roots []string
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramData"} {
		if v := os.Getenv(env); v != "" {
			roots = append(roots, v)
		}
	}
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	roots = append(roots, filepath.Join(drive+`\`, "Users"))
	return dedupeStrings(roots)
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func sbomDefaultExcludes() []string {
	drive := os.Getenv("SystemDrive")
	if drive == "" {
		drive = "C:"
	}
	users := filepath.Join(drive+`\`, "Users")
	return []string{
		filepath.Join(users, `*\AppData\Local\Temp`),
		filepath.Join(users, `*\AppData\Local\Microsoft\Windows\INetCache`),
		filepath.Join(users, `*\AppData\Local\Packages`),
		filepath.Join(os.Getenv("ProgramData"), `Microsoft\Windows Defender`),
		filepath.Join(os.Getenv("ProgramData"), `Package Cache`),
	}
}

// sbomManagedBy: Windows has no distribution whose advisories cover what
// applications bundle, so nothing is set aside.
func sbomManagedBy(string) string { return "" }

// sbomMountFilter refuses a root on a network drive. Junctions and mount
// folders inside a root are reparse points, which the walk does not
// follow.
func sbomMountFilter() func(string) bool {
	return func(p string) bool {
		vol := filepath.VolumeName(p)
		if vol == "" || len(p) > len(vol)+1 {
			return false
		}
		root, err := windows.UTF16PtrFromString(vol + `\`)
		if err != nil {
			return false
		}
		return windows.GetDriveType(root) == windows.DRIVE_REMOTE
	}
}

var procSetThreadPriority = windows.NewLazySystemDLL("kernel32.dll").NewProc("SetThreadPriority")

// lowerSBOMThreadPriority puts the calling (locked) thread in background
// processing mode, which lowers its I/O and memory priority as well as
// its CPU priority.
func lowerSBOMThreadPriority() {
	const threadModeBackgroundBegin = 0x00010000
	_, _, _ = procSetThreadPriority.Call(uintptr(windows.CurrentThread()), threadModeBackgroundBegin)
}
