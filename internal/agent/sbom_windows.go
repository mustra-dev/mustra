//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"unsafe"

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

// trustedInstaller is the account of Windows' own servicing, which installs
// and updates the system's components and nobody else's.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// sbomManagedBy marks what Windows itself installed and updates: a file that
// belongs to TrustedInstaller and that its permissions let nobody else write.
// The folder says nothing here. Administrators can add files to System32, and
// Windows' own programs share Program Files with everybody else's.
//
// Programs installed by an MSI, .NET and PowerShell among them, belong to
// SYSTEM or Administrators, and Store apps are their publishers': both are
// matched like any other software.
func sbomManagedBy(p string) string {
	p, _, _ = strings.Cut(p, "!/") // inside an archive: the archive's file
	if onlyWindowsWrites(p) {
		return "os"
	}
	return ""
}

func onlyWindowsWrites(p string) bool {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || owner.String() != trustedInstaller {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil { // no list at all lets everybody in
		return false
	}
	const fileWriteData, fileAppendData = 0x2, 0x4
	const write = fileWriteData | fileAppendData | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER | windows.GENERIC_WRITE | windows.GENERIC_ALL
	for i := range uint32(acl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return false
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE { // a conditional grant: not read, so not trusted
			return false
		}
		if ace.Mask&write != 0 && (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String() != trustedInstaller {
			return false
		}
	}
	return true
}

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
