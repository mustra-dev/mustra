//go:build windows

package agent

import (
	"encoding/binary"
	"os"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// revealFS says how files are recognised as unchanged.
//
// On Windows a program can set a file's change time as well as its other
// times, if its user may write to the file. So the file's number in the
// volume's change journal counts too: every change gives it a new one, setting
// the times included, and only an administrator can interfere with the
// journal. Files on a volume that keeps no journal, or that is not NTFS or
// ReFS, are read every time.
type revealFS struct{}

type revealBasicInfo struct {
	Created, Accessed, Written, Changed int64
	Attributes                          uint32
	_                                   uint32
}

func (*revealFS) stateAt(path string) (state revealState, ok bool) {
	name, err := extendedPath(path)
	if err != nil {
		return state, false
	}
	h, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return state, false
	}
	defer windows.CloseHandle(h)
	state, _, ok = revealHandleState(h)
	return state, ok
}

func revealOpenState(f *os.File) (state revealState, changed time.Time, ok bool) {
	return revealHandleState(windows.Handle(f.Fd()))
}

func revealHandleState(h windows.Handle) (state revealState, changed time.Time, ok bool) {
	var fsName [32]uint16
	if windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, nil, &fsName[0], uint32(len(fsName))) != nil {
		return state, changed, false
	}
	if n := windows.UTF16ToString(fsName[:]); n != "NTFS" && n != "ReFS" {
		return state, changed, false
	}
	var info windows.ByHandleFileInformation
	var basic revealBasicInfo
	if windows.GetFileInformationByHandle(h, &info) != nil ||
		windows.GetFileInformationByHandleEx(h, windows.FileBasicInfo, (*byte)(unsafe.Pointer(&basic)), uint32(unsafe.Sizeof(basic))) != nil ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return state, changed, false
	}
	usn := revealJournalNumber(h)
	if usn == 0 {
		return state, changed, false
	}
	var b []byte
	for _, v := range []uint32{info.FileSizeHigh, info.FileSizeLow, info.FileIndexHigh, info.FileIndexLow} {
		b = binary.LittleEndian.AppendUint32(b, v)
	}
	for _, v := range []int64{basic.Written, basic.Changed, usn} {
		b = binary.LittleEndian.AppendUint64(b, uint64(v))
	}
	at := windows.Filetime{LowDateTime: uint32(basic.Changed & 0xffffffff), HighDateTime: uint32(basic.Changed >> 32 & 0xffffffff)}
	return short(b), time.Unix(0, at.Nanoseconds()), true
}

// revealJournalNumber is the file's last number in the change journal, 0 when
// there is none.
func revealJournalNumber(h windows.Handle) int64 {
	var buf [1024]byte
	var n uint32
	if windows.DeviceIoControl(h, windows.FSCTL_READ_FILE_USN_DATA, nil, 0, &buf[0], uint32(len(buf)), &n, nil) != nil || n < 48 {
		return 0
	}
	// USN_RECORD_V2 has 8-byte file numbers before the journal number, V3 has
	// 16-byte ones.
	switch binary.LittleEndian.Uint16(buf[4:]) {
	case 2:
		return int64(binary.LittleEndian.Uint64(buf[24:]))
	case 3:
		return int64(binary.LittleEndian.Uint64(buf[40:]))
	}
	return 0
}
