//go:build !windows

package agent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// openRegular opens a file for reading without following a link in its last
// component and without waiting on a pipe put there.
func openRegular(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, os.ErrInvalid
	}
	return f, nil
}

// findingFile is an open file together with the folder it was opened in, so it
// can be removed without looking its path up again.
type findingFile struct {
	File *os.File
	dir  int
	base string
	st   unix.Stat_t
}

func (f *findingFile) Close() {
	f.File.Close()
	unix.Close(f.dir)
}

func (f *findingFile) Meta() revealKept {
	k := revealKept{Mode: uint32(f.st.Mode) & 0o777, UID: f.st.Uid, GID: f.st.Gid, Modified: time.Unix(f.st.Mtim.Unix())}
	k.Attrs, k.Left = readRevealAttrs(int(f.File.Fd()))
	return k
}

const openDirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

func retryEINTR(f func() error) error {
	for {
		if err := f(); err != unix.EINTR {
			return err
		}
	}
}

func openatRetry(dir int, name string, flags int, mode uint32) (fd int, err error) {
	err = retryEINTR(func() error { fd, err = unix.Openat(dir, name, flags, mode); return err })
	return fd, err
}

// openParent opens the folder a path is in, one component at a time. A link on
// the way is followed only if an administrator made it (macOS has /var and
// /tmp as links): one a user made would send this to a folder of their choice.
func openParent(path string) (dir int, base string, err error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return -1, "", errRevealNotPlain
	}
	todo := strings.Split(strings.Trim(filepath.Dir(path), "/"), "/")
	if dir, err = openatRetry(unix.AT_FDCWD, "/", openDirFlags, 0); err != nil {
		return -1, "", err
	}
	for links := 0; len(todo) > 0; {
		name := todo[0]
		todo = todo[1:]
		if name == "" || name == "." {
			continue
		}
		next, err := openatRetry(dir, name, openDirFlags, 0)
		if err == nil {
			unix.Close(dir)
			dir = next
			continue
		}
		var st unix.Stat_t
		if unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || uint32(st.Mode)&unix.S_IFMT != unix.S_IFLNK {
			unix.Close(dir)
			return -1, "", err
		}
		links++
		target := make([]byte, 4096)
		n := 0
		if links <= 10 && adminOwned(st) && adminOnlyWritable(dir) {
			n, _ = unix.Readlinkat(dir, name, target)
		}
		if n <= 0 || n == len(target) {
			unix.Close(dir)
			return -1, "", errRevealPath
		}
		to := string(target[:n])
		if strings.HasPrefix(to, "/") {
			unix.Close(dir)
			if dir, err = openatRetry(unix.AT_FDCWD, "/", openDirFlags, 0); err != nil {
				return -1, "", err
			}
		}
		todo = append(strings.Split(to, "/"), todo...)
	}
	return dir, filepath.Base(path), nil
}

// adminOwned: root, or the user the agent runs as.
func adminOwned(st unix.Stat_t) bool { return st.Uid == 0 || int(st.Uid) == os.Geteuid() }

func adminOnlyWritable(dir int) bool {
	var st unix.Stat_t
	return unix.Fstat(dir, &st) == nil && adminOwned(st) && uint32(st.Mode)&0o022 == 0
}

func openFinding(path string) (*findingFile, error) {
	dir, base, err := openParent(path)
	if err != nil {
		return nil, err
	}
	fd, err := openatRetry(dir, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		unix.Close(dir)
		if err == unix.ELOOP || err == unix.ENXIO || err == unix.EOPNOTSUPP {
			err = errRevealNotPlain // a link, or a pipe or socket
		}
		return nil, err
	}
	f := &findingFile{File: os.NewFile(uintptr(fd), path), dir: dir, base: base}
	err = unix.Fstat(fd, &f.st)
	switch {
	case err != nil:
	case uint32(f.st.Mode)&unix.S_IFMT != unix.S_IFREG:
		err = errRevealNotPlain
	case f.st.Nlink != 1:
		err = errRevealLinked
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// privateDir makes a folder only the agent can enter inside dir. A file moved
// into it is out of reach of whoever owns dir.
func privateDir(dir int) (fd int, name string, err error) {
	raw := make([]byte, 12)
	if _, err := rand.Read(raw); err != nil {
		return -1, "", err
	}
	name = ".mustra-" + hex.EncodeToString(raw)
	if err := unix.Mkdirat(dir, name, 0o700); err != nil {
		return -1, "", err
	}
	fd, err = openatRetry(dir, name, openDirFlags, 0)
	if err != nil {
		_ = unix.Unlinkat(dir, name, unix.AT_REMOVEDIR)
		return -1, "", err
	}
	// The owner of dir can swap folders in it; ours is the one that is ours.
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || int(st.Uid) != os.Geteuid() || uint32(st.Mode)&0o777 != 0o700 {
		unix.Close(fd)
		return -1, "", errRevealChanged
	}
	return fd, name, nil
}

// Remove deletes the open file. Unlinking by name could hit a file put there
// after the check, so whatever has the name is first moved where nobody else
// can reach it, and deleted only if it is the file that was checked. If it is
// not, it goes back.
func (f *findingFile) Remove(sum string) error {
	private, name, err := privateDir(f.dir)
	if err != nil {
		return fmt.Errorf("the file could not be removed: %w", err)
	}
	defer func() {
		unix.Close(private)
		_ = unix.Unlinkat(f.dir, name, unix.AT_REMOVEDIR)
	}()
	const taken = "file"
	if err := unix.Renameat(f.dir, f.base, private, taken); err != nil {
		if err == unix.ENOENT {
			return errRevealGone
		}
		return fmt.Errorf("the file could not be removed: %w", err)
	}
	var st unix.Stat_t
	err = unix.Fstatat(private, taken, &st, unix.AT_SYMLINK_NOFOLLOW)
	switch {
	case err != nil:
	case st.Dev != f.st.Dev || st.Ino != f.st.Ino:
		err = errRevealChanged
	case st.Nlink != 1:
		err = errRevealLinked
	default:
		err = f.unchanged(sum)
	}
	if err == nil {
		err = unix.Unlinkat(private, taken, 0)
	}
	if err != nil {
		if back := renameNoReplace(private, taken, f.dir, f.base); back != nil {
			return fmt.Errorf("%w. It could not be put back under its name (%v) and is in the folder %s beside it", err, back, name)
		}
	}
	return err
}

// linkNoReplace is renameNoReplace for file systems without that call.
func linkNoReplace(fromDir int, from string, toDir int, to string) error {
	if err := unix.Linkat(fromDir, from, toDir, to, 0); err != nil {
		return err
	}
	return unix.Unlinkat(fromDir, from, 0)
}

// placeRevealFile puts a quarantined file back, with its owner, mode,
// extended attributes and modification time, never over a file that is there.
// It is built in a private folder, so it is not reachable until it is
// complete. whole is false when the file system refused some attributes.
func placeRevealFile(meta revealKept, content io.Reader) (whole bool, err error) {
	dir, base, err := openParent(meta.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, errors.New("the folder the file was in is gone; the file is still in quarantine")
		}
		return false, err
	}
	defer unix.Close(dir)
	private, name, err := privateDir(dir)
	if err != nil {
		return false, fmt.Errorf("the file could not be restored: %w", err)
	}
	const placed = "file"
	defer func() {
		_ = unix.Unlinkat(private, placed, 0)
		unix.Close(private)
		_ = unix.Unlinkat(dir, name, unix.AT_REMOVEDIR)
	}()
	fd, err := openatRetry(private, placed, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return false, fmt.Errorf("the file could not be restored: %w", err)
	}
	f := os.NewFile(uintptr(fd), meta.Path)
	defer f.Close()
	_, err = io.Copy(f, content)
	if err == nil {
		err = f.Chown(int(meta.UID), int(meta.GID))
	}
	if err == nil {
		err = f.Chmod(os.FileMode(meta.Mode & 0o777))
	}
	if err == nil {
		// After the mode, which would change an access list.
		whole = writeRevealAttrs(fd, meta.Attrs)
		tv := unix.NsecToTimeval(meta.Modified.UnixNano())
		err = unix.Futimes(fd, []unix.Timeval{tv, tv})
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = renameNoReplace(private, placed, dir, base)
	}
	if err == unix.EEXIST {
		return false, errRevealTaken
	}
	if err != nil {
		return false, fmt.Errorf("the file could not be restored and is still in quarantine: %w", err)
	}
	return whole, nil
}

func makeAdminDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fd, err := openatRetry(unix.AT_FDCWD, dir, openDirFlags, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if !adminOwned(st) {
		return errors.New("it belongs to another user")
	}
	return unix.Fchmod(fd, 0o700)
}
