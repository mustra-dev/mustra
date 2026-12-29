//go:build windows

package agent

import (
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func memoryScanSupported() error { return nil }

// neverRead keeps the scan away from lsass. It holds everybody's
// credentials, and opening it for reading is what security products alert
// on, whoever does it.
func neverRead(name string) string {
	if strings.EqualFold(name, "lsass.exe") || strings.EqualFold(name, "lsaiso.exe") {
		return skipLSASS
	}
	return ""
}

type windowsMemory struct{ h windows.Handle }

func openProcMemory(pid int32) (procMemory, error) {
	if pid <= 4 {
		return nil, os.ErrPermission // the idle process and the kernel
	}
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_INFORMATION|windows.PROCESS_VM_READ, false, uint32(pid))
	if err != nil {
		return nil, err
	}
	return &windowsMemory{h: h}, nil
}

func (m *windowsMemory) Close() error { return windows.CloseHandle(m.h) }

func (m *windowsMemory) read(addr uint64, b []byte) bool {
	if len(b) == 0 {
		return true
	}
	var n uintptr
	err := windows.ReadProcessMemory(m.h, uintptr(addr), &b[0], uintptr(len(b)), &n)
	return err == nil && n == uintptr(len(b))
}

const (
	memPrivate = 0x20000
	// maxRegions ends the walk of a process whose memory map does not
	// come to an end.
	maxRegions = 1 << 20
)

// windowsPerms puts a page protection in the letters used on Linux, and
// says whether the memory can be read at all.
func windowsPerms(protect uint32) (perms string, ok bool) {
	if protect&(windows.PAGE_GUARD|windows.PAGE_NOACCESS|windows.PAGE_NOCACHE|windows.PAGE_WRITECOMBINE) != 0 {
		return "", false
	}
	switch protect & 0xFF {
	case windows.PAGE_READONLY:
		return "r--", true
	case windows.PAGE_READWRITE, windows.PAGE_WRITECOPY:
		return "rw-", true
	case windows.PAGE_EXECUTE_READ:
		return "r-x", true
	case windows.PAGE_EXECUTE_READWRITE, windows.PAGE_EXECUTE_WRITECOPY:
		return "rwx", true
	}
	return "", false
}

// regions lists committed memory that is the process's own, and the
// writable parts of mapped files and images. The rest is on disk, where a
// scan of files finds it.
func (m *windowsMemory) regions(stop func() bool) (out []memRegion, partial bool, err error) {
	var addr uintptr
	for i := 0; ; i++ {
		if i == maxRegions || (i%1024 == 1023 && stop()) {
			return out, true, nil
		}
		var mbi windows.MemoryBasicInformation
		if err := windows.VirtualQueryEx(m.h, addr, &mbi, unsafe.Sizeof(mbi)); err != nil {
			// Past the last region the query fails; at the first, the
			// process is gone or off limits.
			if i == 0 {
				return nil, false, err
			}
			return out, false, nil
		}
		next := mbi.BaseAddress + mbi.RegionSize
		if perms, ok := windowsPerms(mbi.Protect); ok && mbi.State == windows.MEM_COMMIT &&
			(mbi.Type == memPrivate || strings.Contains(perms, "w")) {
			out = append(out, memRegion{start: uint64(mbi.BaseAddress), end: uint64(next), perms: perms})
		}
		if next <= addr {
			return out, false, nil
		}
		addr = next
	}
}
