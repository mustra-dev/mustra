package agent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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

func backupStamp() string { return time.Now().UTC().Format("20060102T150405Z") }

// replaceFile writes data to path with the owner and mode of the file that is
// there, or with mode when there is none, and keeps the old one beside it.
// When it fails, nothing has changed.
func replaceFile(path string, data []byte, mode fs.FileMode, stamp string) (replacedFile, error) {
	r := replacedFile{path: behindLink(path)}
	// A first install may name a directory that does not exist yet.
	if err := os.MkdirAll(filepath.Dir(r.path), 0o755); err != nil {
		return r, fmt.Errorf("create %s: %w", filepath.Dir(r.path), err)
	}
	if st, err := os.Stat(r.path); err == nil {
		mode = st.Mode().Perm()
		r.backup = r.path + ".mustra-bak-" + stamp
		if err := copyFile(r.path, r.backup, st); err != nil {
			return r, fmt.Errorf("back up %s: %w", r.path, err)
		}
	} else if to, err := os.Readlink(r.path); err == nil {
		r.link = to
	}
	if err := writeLike(r.path, data, mode); err != nil {
		if r.backup != "" {
			_ = os.Remove(r.backup)
		}
		return r, fmt.Errorf("write %s: %w", r.path, err)
	}
	return r, nil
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

func copyFile(src, dst string, st fs.FileInfo) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if err := os.WriteFile(dst, data, st.Mode().Perm()); err != nil {
		return err
	}
	// The backup holds a private key: give it exactly the original's mode,
	// whatever the umask or an existing file left behind.
	if err := os.Chmod(dst, st.Mode().Perm()); err != nil && !modeManagedByFS(err) {
		return err
	}
	chownLike(dst, st)
	return nil
}

// writeLike replaces path atomically, keeping the old file's owner and mode
// when there was one (Pi-hole's tls.pem belongs to the pihole user).
func writeLike(path string, data []byte, mode fs.FileMode) error {
	old, statErr := os.Stat(path)
	tmp, err := os.CreateTemp(filepath.Dir(path), ".mustra-cert-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Chmod(name, mode); err != nil && !modeManagedByFS(err) {
		os.Remove(name)
		return err
	}
	if statErr == nil {
		chownLike(name, old)
	}
	return os.Rename(name, path)
}

// modeManagedByFS reports a chmod refused by a filesystem that sets
// permissions itself: Proxmox's /etc/pve (pmxcfs) gives every file there
// root:www-data 0640 and answers chmod with EPERM. The file is written and
// as protected as that filesystem makes it, so the install carries on.
func modeManagedByFS(err error) bool {
	return errors.Is(err, fs.ErrPermission)
}
