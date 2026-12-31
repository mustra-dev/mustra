//go:build !windows

package agent

import (
	"context"
	"fmt"
	"math"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

func deployUser(wanted string) (string, error) {
	sessions, e := loginSessions(context.Background())
	if e != nil {
		return "", e
	}
	names := map[string]bool{}
	for _, s := range sessions {
		if s.User != "root" && (wanted == "" || s.User == wanted) {
			names[s.User] = true
		}
	}
	if len(names) != 1 {
		return "", fmt.Errorf("expected one matching logged-in user, found %d", len(names))
	}
	for name := range names {
		return name, nil
	}
	return "", fmt.Errorf("no logged-in user")
}

// parseDeployID refuses an ID that would not survive the conversions it goes
// through: one that wraps to 0 would run the command as root. The bound is
// what fits an int on every platform, so the result is the same on any build.
func parseDeployID(s string) (int, error) {
	n, e := strconv.ParseUint(s, 10, 32)
	if e != nil {
		return 0, e
	}
	if n > math.MaxInt32 {
		return 0, fmt.Errorf("user or group ID %s is out of range", s)
	}
	return int(n), nil
}

func configureDeployUser(ctx context.Context, cmd *exec.Cmd, wanted, dir string) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	name, e := deployUser(wanted)
	if e != nil {
		return e
	}
	u, e := user.Lookup(name)
	if e != nil {
		return e
	}
	uid, e := parseDeployID(u.Uid)
	if e != nil {
		return e
	}
	gid, e := parseDeployID(u.Gid)
	if e != nil {
		return e
	}
	if os.Geteuid() != 0 && os.Geteuid() != uid {
		return fmt.Errorf("agent cannot switch to user %s", name)
	}
	if e = handDirToUser(dir, name, uid, gid); e != nil {
		return e
	}
	parent := filepath.Dir(dir)
	// A custom verification sensor has its own top-level temporary directory;
	// never chmod the system temporary directory when switching its identity.
	if strings.HasPrefix(filepath.Base(parent), "mustra-deploy-") {
		if e = os.Chmod(parent, 0711); e != nil {
			return e
		}
	}
	groups, e := u.GroupIds()
	if e != nil {
		return e
	}
	var groupIDs []uint32
	for _, g := range groups {
		n, err := strconv.ParseUint(g, 10, 32)
		if err != nil {
			return err
		}
		groupIDs = append(groupIDs, uint32(n))
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groupIDs}
	cmd.Env = append(cmd.Env, "HOME="+u.HomeDir, "USER="+name, "LOGNAME="+name)
	return nil
}
func deployRegistryValue(path, name string) (string, error) {
	return "", fmt.Errorf("registry checks require Windows")
}
func deployFileVersion(ctx context.Context, path string) (string, error) {
	if runtime.GOOS != "darwin" {
		return "", fmt.Errorf("file version metadata unavailable; use a sensor or package version check")
	}
	if _, e := os.Stat(path); e != nil {
		return "", e
	}
	out, e := exec.CommandContext(ctx, "/usr/bin/defaults", "read", path, "CFBundleShortVersionString").Output()
	return strings.TrimSpace(string(out)), e
}
func deployReboot(ctx context.Context) error {
	return scheduleRestart(ctx, 1, "Restart required by a mustra deployment")
}

func cleanupDeployUser(cmd *exec.Cmd) {}

// handDirToUser gives the deployment's private workspace to the selected
// user. This runs again before every step and retry, by which time the user
// may have written into the directory, so nothing in it is followed: a link
// would hand the user ownership of whatever it points at. Anything that is not
// a plain file or directory is refused rather than passed over.
func handDirToUser(dir, name string, uid, gid int) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	return handEntryToUser(root, ".", name, uid, gid)
}

// handEntryToUser works on the opened entry, never on its path: the user may
// have a program running that swaps one for a link in between.
func handEntryToUser(root *os.Root, path, name string, uid, gid int) error {
	refuse := func(why string) error {
		return fmt.Errorf("refusing to hand %s to %s: %s", filepath.Join(root.Name(), path), name, why)
	}
	fi, err := root.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() && !fi.Mode().IsRegular() {
		return refuse("not a regular file or directory")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && !fi.IsDir() && int64(st.Uid) == int64(uid) {
		return nil // already the user's, and perhaps not readable
	}
	f, err := root.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err = f.Stat(); err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() && !fi.Mode().IsRegular() {
		return refuse("not a regular file or directory")
	}
	// Another name of a file elsewhere: macOS and FreeBSD let anybody link to
	// a file of root's, which would become the user's here.
	if !fi.IsDir() && st.Nlink > 1 && int64(st.Uid) != int64(uid) {
		return refuse("it has another name elsewhere")
	}
	if err := f.Chown(uid, gid); err != nil {
		return err
	}
	if !fi.IsDir() {
		return nil
	}
	entries, err := f.ReadDir(-1)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := handEntryToUser(root, filepath.Join(path, e.Name()), name, uid, gid); err != nil {
			return err
		}
	}
	return nil
}
