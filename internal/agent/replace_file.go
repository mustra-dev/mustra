package agent

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// replacedFile is one file replaceFile wrote, and what undo needs to put back
// what was there before.
type replacedFile struct {
	path   string // the file itself, behind any link that was followed
	backup string // empty when there was no file before
	link   string // where a link pointed whose target did not exist
}

const backupMark = ".mustra-bak-"

// backupSuffix is what writeBackup puts after backupMark.
var backupSuffix = regexp.MustCompile(`^\d{8}T\d{6}Z(-[2-9])?$`)

func backupStamp() string { return time.Now().UTC().Format("20060102T150405Z") }

// replaceFile writes what edit makes of the file at path, nil when there is
// none, with the owner and mode of that file, or with mode for a new one, and
// keeps the old one beside it. When it fails, nothing has changed.
//
// The folder may belong to a user who is not to have root's rights: every
// owner and mode is set on the open file, never by a name that could have
// become a link to another file meanwhile, and nothing is written to a file
// that is there already.
func replaceFile(path string, edit func(old []byte) ([]byte, error), mode fs.FileMode, stamp string) (replacedFile, error) {
	r := replacedFile{path: behindLink(path)}
	old, st, err := readWithInfo(r.path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return r, fmt.Errorf("read %s: %w", r.path, err)
	}
	data, err := edit(old)
	if err != nil {
		return r, err
	}
	// A first install may name a directory that does not exist yet.
	if err := os.MkdirAll(filepath.Dir(r.path), 0o755); err != nil {
		return r, fmt.Errorf("create %s: %w", filepath.Dir(r.path), err)
	}
	if st != nil {
		mode = st.Mode().Perm()
		if r.backup, err = writeBackup(r.path+backupMark+stamp, old, st); err != nil {
			return r, fmt.Errorf("back up %s: %w", r.path, err)
		}
	} else if to, err := os.Readlink(r.path); err == nil {
		r.link = to
	}
	if err := writeLike(r.path, data, mode, st); err != nil {
		if r.backup != "" {
			_ = os.Remove(r.backup)
		}
		return r, fmt.Errorf("write %s: %w", r.path, err)
	}
	return r, nil
}

// readWithInfo reads a file and what it says about its owner and mode, of one
// and the same file. The information is nil when there is none.
func readWithInfo(path string) ([]byte, fs.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, nil, errors.New("not a file")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, nil, err
	}
	return data, withAccess(f, st), nil
}

// dropOlderBackups removes the backups that earlier changes of this file left
// beside it, once this one has worked. Nothing reads them: undo only uses the
// one just made, which stays for whoever wants the last file back. Each holds
// a private key or a secret, and every renewal added one. Only names that
// writeBackup makes are touched, and none newer than this change's.
func (r replacedFile) dropOlderBackups() {
	if r.backup == "" {
		return
	}
	// Held open, so that what was listed is what is removed from.
	dir, err := os.OpenRoot(filepath.Dir(r.path))
	if err != nil {
		return
	}
	defer dir.Close()
	entries, err := fs.ReadDir(dir.FS(), ".")
	if err != nil {
		return
	}
	prefix := filepath.Base(r.path) + backupMark
	kept := strings.TrimPrefix(filepath.Base(r.backup), prefix)
	for _, e := range entries {
		stamp, ok := strings.CutPrefix(e.Name(), prefix)
		if ok && e.Type().IsRegular() && backupSuffix.MatchString(stamp) && stamp < kept {
			_ = dir.Remove(e.Name())
		}
	}
}

func (r replacedFile) undo() error {
	if r.backup != "" {
		return os.Rename(r.backup, r.path)
	}
	if err := os.Remove(r.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if r.link != "" {
		return os.Symlink(r.link, r.path)
	}
	return nil
}

// undoAll puts everything back and says what that came to, for the end of the
// message that explains why. what is "certificate" or "file".
func undoAll(files []replacedFile, what string) string {
	var failed []string
	restored := false
	for _, f := range files {
		if err := f.undo(); err != nil {
			failed = append(failed, err.Error())
		}
		restored = restored || f.backup != ""
	}
	switch {
	case len(failed) > 0:
		return "putting back what was there before failed too: " + strings.Join(failed, "; ")
	case restored:
		return "the previous " + what + " was restored"
	}
	return "there was no " + what + " before, so the new one was removed"
}

// writeBackup writes data to a new file, name or name with a number, and
// returns which. It holds a private key: it gets exactly the original's owner
// and mode, whatever the umask.
func writeBackup(name string, data []byte, st fs.FileInfo) (string, error) {
	path := name
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	for i := 2; errors.Is(err, fs.ErrExist) && i < 10; i++ {
		path = fmt.Sprintf("%s-%d", name, i)
		f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	}
	if err != nil {
		return "", err
	}
	if err := fillFile(f, data, st.Mode().Perm(), st); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

// writeLike replaces path atomically, with the owner of the file that was
// there, when there was one (Pi-hole's tls.pem belongs to the pihole user).
func writeLike(path string, data []byte, mode fs.FileMode, old fs.FileInfo) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".mustra-cert-*")
	if err != nil {
		return err
	}
	if err := fillFile(tmp, data, mode, old); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		os.Remove(tmp.Name()) // it can hold a private key
		return err
	}
	return nil
}

// fillFile writes and closes a new file and gives it its mode and owner.
func fillFile(f *os.File, data []byte, mode fs.FileMode, like fs.FileInfo) error {
	// Before there is anything in it to read.
	var err error
	if like != nil {
		err = accessLike(f, like)
	} else if mode&0o077 == 0 {
		err = closeToOthers(f)
	}
	if err == nil {
		_, err = f.Write(data)
	}
	if err == nil && like != nil {
		chownLike(f, like)
	}
	if err == nil {
		// After the owner, whose change can take mode bits away.
		if err = f.Chmod(mode); err != nil && modeManagedByFS(err) {
			err = nil
		}
	}
	if ce := f.Close(); err == nil {
		err = ce
	}
	return err
}

// modeManagedByFS reports a chmod refused by a filesystem that sets
// permissions itself: Proxmox's /etc/pve (pmxcfs) gives every file there
// root:www-data 0640 and answers chmod with EPERM. The file is written and
// as protected as that filesystem makes it, so the install carries on.
func modeManagedByFS(err error) bool {
	return errors.Is(err, fs.ErrPermission)
}
