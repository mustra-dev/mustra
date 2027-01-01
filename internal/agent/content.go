package agent

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// What a check or a watched path names can belong to a user of the endpoint,
// who can put anything there: a pipe nobody writes to, a link to /dev/zero, or
// one to /proc/kmsg, which looks like an empty file, never ends, and loses the
// system log what is read from it. The agent reads such a path with this.

const (
	// maxContentBytes is the most a check reads of one file.
	maxContentBytes = 32 << 20
	// contentTime bounds waiting for a file that can keep a reader waiting,
	// as some under /proc can.
	contentTime = 10 * time.Second
)

var errNotAFile = errors.New("not a regular file")

// openContent opens a file to be read whole. It follows links, as what reads
// the file for real does, but not from elsewhere into the system's own
// filesystems. /etc/mtab is the one link of that kind systems come with.
func openContent(path string) (*os.File, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "read", Path: path, Err: errNotAFile}
	}
	// A path that names a system filesystem itself is what its author wants,
	// and is not resolved: /proc/1/root leads elsewhere than it reads.
	if runtime.GOOS != "windows" && !inSystemFS(filepath.Clean(path)) {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return nil, err
		}
		if inSystemFS(resolved) && filepath.Base(resolved) != "mounts" {
			return nil, &fs.PathError{Op: "read", Path: path, Err: fmt.Errorf("a link to %s, which is not followed", resolved)}
		}
		path = resolved
	}
	f, err := openNoWait(path)
	if err != nil {
		return nil, err
	}
	// It can have been replaced since.
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, &fs.PathError{Op: "read", Path: path, Err: errNotAFile}
	}
	_ = f.SetReadDeadline(time.Now().Add(contentTime)) // a file on a disk has none, and needs none
	return f, nil
}

func inSystemFS(path string) bool {
	for _, sys := range []string{"/proc", "/sys", "/dev"} {
		if path == sys || strings.HasPrefix(path, sys+"/") {
			return true
		}
	}
	return false
}

// readContent is a file's content for a check. /dev/null is an empty file
// here: linking a unit or a configuration file to it is how one is masked.
func readContent(path string) ([]byte, error) {
	if to, err := filepath.EvalSymlinks(path); err == nil && to == os.DevNull {
		return nil, nil
	}
	f, err := openContent(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxContentBytes+1))
	if err == nil && len(data) > maxContentBytes {
		err = fmt.Errorf("%s is larger than the %d MB a check reads", path, maxContentBytes>>20)
	}
	return data, err
}
