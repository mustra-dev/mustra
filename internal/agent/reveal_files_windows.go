//go:build windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openRegular(path string) (*os.File, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}

// findingFile is a file opened so that nobody else can write, rename or delete
// it while the handle is open, and that can be deleted through the handle: no
// path is looked up after the check.
type findingFile struct {
	File     *os.File
	modified time.Time
}

func (f *findingFile) Close() { f.File.Close() }

func (f *findingFile) Meta() revealKept { return revealKept{Modified: f.modified} }

func extendedPath(path string) (*uint16, error) {
	switch {
	case strings.HasPrefix(path, `\\?\`) || strings.HasPrefix(path, `\\.\`):
		return nil, errRevealNotPlain
	case strings.HasPrefix(path, `\\`):
		return windows.UTF16PtrFromString(`\\?\UNC\` + path[2:])
	}
	return windows.UTF16PtrFromString(`\\?\` + path)
}

// isAt reports whether an open handle is at the path it was opened by: it is
// not when a folder on the way is a junction or a link.
func isAt(h windows.Handle, path string) bool {
	buf := make([]uint16, 32768)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || n == 0 || int(n) >= len(buf) {
		return false
	}
	final := windows.UTF16ToString(buf[:n])
	if rest, ok := strings.CutPrefix(final, `\\?\UNC\`); ok {
		final = `\\` + rest
	} else {
		final = strings.TrimPrefix(final, `\\?\`)
	}
	return strings.EqualFold(final, path)
}

func openFinding(path string) (*findingFile, error) {
	name, err := extendedPath(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.DELETE, windows.FILE_SHARE_READ, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
			return nil, errors.New("the file is open in another program. Nothing was done; try again when it is closed")
		}
		return nil, err
	}
	var info windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(h, &info)
	switch {
	case err != nil:
	case info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DEVICE) != 0:
		err = errRevealNotPlain
	case info.NumberOfLinks != 1:
		err = errRevealLinked
	case !isAt(h, path):
		err = errRevealPath
	}
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return &findingFile{File: os.NewFile(uintptr(h), path), modified: time.Unix(0, info.LastWriteTime.Nanoseconds())}, nil
}

// Remove deletes the open file through its handle.
func (f *findingFile) Remove(sum string) error {
	if err := f.unchanged(sum); err != nil {
		return err
	}
	if err := deleteByHandle(windows.Handle(f.File.Fd())); err != nil {
		return fmt.Errorf("the file could not be removed: %w", err)
	}
	return nil
}

func deleteByHandle(h windows.Handle) error {
	flags := uint32(windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS | windows.FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE)
	err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&flags)), uint32(unsafe.Sizeof(flags)))
	if err == nil {
		return nil
	}
	// Not every file system, nor Windows before 10, has the newer call.
	del := byte(1)
	return windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &del, 1)
}

// placeRevealFile puts a quarantined file back, never over one that is there.
// It takes the permissions of the folder, as any new file does. The folder is
// held open meanwhile, which stops it and those above it from being renamed.
func placeRevealFile(meta revealKept, data []byte) error {
	parent := filepath.Dir(meta.Path)
	name, err := extendedPath(parent)
	if err != nil {
		return err
	}
	dir, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("the folder the file was in is gone; the file is still in quarantine")
		}
		return err
	}
	defer windows.CloseHandle(dir)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(dir, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || !isAt(dir, parent) {
		return errRevealPath
	}
	if name, err = extendedPath(meta.Path); err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE|windows.DELETE, 0, nil,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return errRevealTaken
	}
	if err != nil {
		return fmt.Errorf("the file could not be restored: %w", err)
	}
	f := os.NewFile(uintptr(h), meta.Path)
	defer f.Close()
	if !isAt(h, meta.Path) {
		_ = deleteByHandle(h)
		return errRevealPath
	}
	_, err = f.Write(data)
	if err == nil {
		when := windows.NsecToFiletime(meta.Modified.UnixNano())
		err = windows.SetFileTime(h, nil, nil, &when)
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		_ = deleteByHandle(h)
		return fmt.Errorf("the file could not be restored and is still in quarantine: %w", err)
	}
	return nil
}

// adminDirSDDL is secretFileSDDL for a folder: what is made in it inherits it.
const adminDirSDDL = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

func makeAdminDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString(adminDirSDDL)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err = windows.CreateDirectory(name, sa); err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	// Under ProgramData an ordinary user may have made the folder first, and
	// its owner can always give themselves access.
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	have, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := have.Owner()
	if err != nil {
		return err
	}
	if !fi.IsDir() || !(owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
		return errors.New("it belongs to another user")
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}
