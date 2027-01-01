//go:build windows

package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/windows"
)

// chownLike keeps no owner on Windows, where access goes by the access list:
// see accessLike.
func chownLike(*os.File, fs.FileInfo) {}

// fileWithAccess is what a file says about itself with its access list.
type fileWithAccess struct {
	fs.FileInfo
	sddl string
}

// withAccess adds the access list of the open file f to what st says of it.
func withAccess(f *os.File, st fs.FileInfo) fs.FileInfo {
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.GROUP_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fileWithAccess{FileInfo: st}
	}
	kept, _ := keptSDDL(sd.String())
	return fileWithAccess{st, kept}
}

// accessLike gives the new file f the access list of the file like describes.
// Without it a private key somebody had closed to other users would get its
// folder's list at every renewal, and under C:\ that lets all users read.
func accessLike(f *os.File, like fs.FileInfo) error {
	old, ok := like.(fileWithAccess)
	if !ok || old.sddl == "" {
		return nil // a volume without access lists, or a file open to all
	}
	sd, err := windows.SecurityDescriptorFromString(old.sddl)
	if err != nil {
		return fmt.Errorf("access list: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("access list: %w", err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return fmt.Errorf("access list: %w", err)
	}
	inherit := windows.SECURITY_INFORMATION(windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		inherit = windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	// f itself was not opened with the right to change its access list.
	name, err := extendedPath(f.Name())
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("access list: %w", err)
	}
	again := os.NewFile(uintptr(h), f.Name())
	defer again.Close()
	one, err := f.Stat()
	if err != nil {
		return err
	}
	two, err := again.Stat()
	if err != nil {
		return err
	}
	if !os.SameFile(one, two) {
		return errors.New("the file was replaced while it was being written")
	}
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|inherit, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("access list: %w", err)
	}
	return nil
}

// closeToOthers gives a new file that is for its owner only to SYSTEM and the
// administrators. Windows takes nothing from the mode, and the file would get
// its folder's access list, which can let all users read.
func closeToOthers(f *os.File) error {
	return accessLike(f, fileWithAccess{sddl: secretFileSDDL})
}

// behindLink follows no link on Windows, where who made one is not checked.
func behindLink(path string) string { return path }
