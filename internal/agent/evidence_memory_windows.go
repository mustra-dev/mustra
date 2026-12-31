//go:build windows

package agent

import (
	"context"
	"fmt"
	"os"

	"golang.org/x/sys/windows"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Windows process memory, as a minidump written by dbghelp's
// MiniDumpWriteDump, called through the system DLL (no cgo). A full-memory
// minidump opens in WinDbg, Visual Studio and Volatility-style tools.
//
// A protected process (lsass with RunAsPPL, antimalware services) refuses
// to be opened, and Defender's attack surface reduction rule for lsass
// blocks reading it: both come back as the error, unchanged.

var (
	dbghelp               = windows.NewLazySystemDLL("dbghelp.dll")
	procMiniDumpWriteDump = dbghelp.NewProc("MiniDumpWriteDump")
)

const (
	miniDumpWithFullMemory       = 0x00000002
	miniDumpWithHandleData       = 0x00000004
	miniDumpWithUnloadedModules  = 0x00000020
	miniDumpWithFullMemoryInfo   = 0x00000800
	miniDumpWithThreadInfo       = 0x00001000
	miniDumpWithTokenInformation = 0x00040000
	miniDumpFlags                = miniDumpWithFullMemory | miniDumpWithHandleData | miniDumpWithUnloadedModules | miniDumpWithFullMemoryInfo | miniDumpWithThreadInfo | miniDumpWithTokenInformation
)

func memoryDumpSupported() error {
	return procMiniDumpWriteDump.Find()
}

func dumpProcessMemory(ctx context.Context, job proto.EvidenceJob, dst string, man *proto.EvidenceManifest) (string, error) {
	pid, maxBytes := job.PID, job.MaxBytes
	p, err := confirmProcess(pid, job.ProcessName)
	if err != nil {
		return "", err
	}
	info := describeEvidenceProcess(p)
	// Private bytes are most of a full-memory dump: refuse up front what
	// cannot fit, rather than write gigabytes and then throw them away.
	if mi, err := p.MemoryInfoWithContext(ctx); err == nil && int64(mi.VMS) > maxBytes {
		return "", fmt.Errorf("pid %d has %d bytes of private memory, more than the %d-byte cap; raise the cap to collect it",
			pid, mi.VMS, maxBytes)
	} else if err == nil {
		if err := evidenceRoom(dst, int64(mi.VMS)); err != nil {
			return "", err
		}
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return "", fmt.Errorf("opening pid %d (a protected process cannot be dumped): %w", pid, err)
	}
	defer windows.CloseHandle(h)
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", err
	}
	r1, _, callErr := procMiniDumpWriteDump.Call(uintptr(h), uintptr(pid), out.Fd(), miniDumpFlags, 0, 0, 0)
	if cerr := out.Close(); cerr != nil && r1 != 0 {
		return "", cerr
	}
	if r1 == 0 {
		return "", fmt.Errorf("MiniDumpWriteDump failed for pid %d: %v", pid, callErr)
	}
	if fi, err := os.Stat(dst); err == nil && fi.Size() > maxBytes {
		return "", fmt.Errorf("the dump of pid %d is %d bytes, more than the %d-byte cap", pid, fi.Size(), maxBytes)
	}
	if !sameProcess(pid, info.CreateTime) {
		return "", fmt.Errorf("the process exited while it was dumped")
	}
	man.Format = "minidump"
	man.Process = info
	return fmt.Sprintf("%s-%d.dmp", safeArtifactName(info.Name), pid), nil
}
