//go:build !windows

package agent

import (
	"encoding/binary"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// revealFS says how files are recognised as unchanged, for one scan.
//
// The kernel sets a file's change time (ctime) on every change to its content
// and its attributes, and there is no call to set it: a person who puts the
// modification time back moves the change time. What is left is somebody who
// can set the system's clock or write to the disk itself, and they are root.
//
// That holds for the file systems in revealKeepsTimes. One that a user or
// another machine runs (FUSE, SMB, NFS) can say what it likes, and FAT has no
// change time, so files there are read every time.
type revealFS struct {
	trusted map[uint64]bool // by device
}

func revealStateOf(st *unix.Stat_t) revealState {
	var b []byte
	for _, v := range []int64{int64(st.Size), st.Mtim.Nano(), st.Ctim.Nano()} {
		b = binary.LittleEndian.AppendUint64(b, uint64(v))
	}
	// The device is left out: its number can change with a restart.
	return short(binary.LittleEndian.AppendUint64(b, uint64(st.Ino)))
}

// stateAt is the state of the file at a path, without reading it.
func (fs *revealFS) stateAt(path string) (revealState, bool) {
	var st unix.Stat_t
	if retryEINTR(func() error { return unix.Lstat(path, &st) }) != nil || uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		return revealState{}, false
	}
	trusted, known := fs.trusted[uint64(st.Dev)]
	if !known {
		// Asked of an open file and noted for the device that file is on:
		// by name, somebody could put another file there in between.
		f, err := openRegular(path)
		if err != nil {
			return revealState{}, false
		}
		defer f.Close()
		if _, _, ok := revealOpenState(f); fs.note(f, ok) != nil {
			return revealState{}, false
		}
		trusted = fs.trusted[uint64(st.Dev)]
	}
	return revealStateOf(&st), trusted
}

func (fs *revealFS) note(f *os.File, trusted bool) error {
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return err
	}
	if fs.trusted == nil {
		fs.trusted = map[uint64]bool{}
	}
	fs.trusted[uint64(st.Dev)] = trusted
	return nil
}

// revealOpenState is the state of an open file and when it last changed. ok is
// false on a file system whose times cannot be relied on.
func revealOpenState(f *os.File) (state revealState, changed time.Time, ok bool) {
	var st unix.Stat_t
	var sfs unix.Statfs_t
	fd := int(f.Fd())
	if unix.Fstat(fd, &st) != nil || retryEINTR(func() error { return unix.Fstatfs(fd, &sfs) }) != nil || !revealKeepsTimes(&sfs) {
		return state, changed, false
	}
	return revealStateOf(&st), time.Unix(st.Ctim.Unix()), true
}
