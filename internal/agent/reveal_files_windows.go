//go:build windows

package agent

import (
	"errors"
	"fmt"
	"io"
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

func (f *findingFile) Meta() revealKept {
	k := revealKept{Modified: f.modified}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.File.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err == nil {
		k.Security, _ = keptSDDL(sd.String())
	}
	k.Left = k.Security == ""
	if mark, err := readMark(f.File.Name()); err == nil {
		k.Attrs = map[string][]byte{markStream: mark}
	} else if !errors.Is(err, os.ErrNotExist) {
		k.Left = true
	}
	return k
}

// markStream is the stream in which Windows notes that a file was downloaded.
// A file that came back without it would open without the usual warnings.
const (
	markStream = "Zone.Identifier"
	maxMark    = 64 << 10
)

// readMark reads the stream of a file that is held open, so that the name
// still leads to it.
func readMark(path string) ([]byte, error) {
	name, err := extendedPath(path + ":" + markStream)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	s := os.NewFile(uintptr(h), path)
	defer s.Close()
	mark, err := io.ReadAll(io.LimitReader(s, maxMark+1))
	if err == nil && len(mark) > maxMark {
		err = errors.New("too large")
	}
	return mark, err
}

func writeMark(path string, mark []byte) error {
	name, err := extendedPath(path + ":" + markStream)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.CREATE_ALWAYS, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return err
	}
	s := os.NewFile(uintptr(h), path)
	_, err = s.Write(mark)
	return errors.Join(err, s.Close())
}

// secureRevealFile gives an open file the owner and access list it had.
func secureRevealFile(h windows.Handle, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	group, _, err := sd.Group()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	inherit := windows.SECURITY_INFORMATION(windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		inherit = windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|
		windows.DACL_SECURITY_INFORMATION|inherit, owner, group, dacl, nil)
}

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

// placeRevealFile puts a quarantined file back, never over one that is there,
// with its owner, access list and the mark of a download. The folder is held
// open meanwhile, which stops it and those above it from being renamed. whole
// is false when the file has the folder's permissions instead, or no mark.
func placeRevealFile(meta revealKept, content io.Reader) (whole bool, err error) {
	parent := filepath.Dir(meta.Path)
	name, err := extendedPath(parent)
	if err != nil {
		return false, err
	}
	dir, err := windows.CreateFile(name, windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, errors.New("the folder the file was in is gone; the file is still in quarantine")
		}
		return false, err
	}
	defer windows.CloseHandle(dir)
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(dir, &info); err != nil {
		return false, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || !isAt(dir, parent) {
		return false, errRevealPath
	}
	if name, err = extendedPath(meta.Path); err != nil {
		return false, err
	}
	// Nobody else can open it until it is closed, by when its access list is
	// in place.
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE|windows.DELETE|windows.WRITE_DAC|windows.WRITE_OWNER, 0, nil,
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if errors.Is(err, windows.ERROR_FILE_EXISTS) || errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return false, errRevealTaken
	}
	if err != nil {
		return false, fmt.Errorf("the file could not be restored: %w", err)
	}
	f := os.NewFile(uintptr(h), meta.Path)
	defer f.Close()
	if !isAt(h, meta.Path) {
		_ = deleteByHandle(h)
		return false, errRevealPath
	}
	_, err = io.Copy(f, content)
	if err == nil {
		whole = meta.Security != "" && secureRevealFile(h, meta.Security) == nil
		if mark, ok := meta.Attrs[markStream]; ok && writeMark(meta.Path, mark) != nil {
			whole = false
		}
		when := windows.NsecToFiletime(meta.Modified.UnixNano())
		err = windows.SetFileTime(h, nil, nil, &when)
	}
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		_ = deleteByHandle(h)
		return false, fmt.Errorf("the file could not be restored and is still in quarantine: %w", err)
	}
	return whole, nil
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
