//go:build darwin || linux

package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// Container engines of Macs' users: Docker Desktop, Colima and Podman machine
// each run as the user and listen in the user's home or temporary folder.
//
// Those folders are the user's to change, and the agent is root, as in
// containers_engines_linux.go: every step below the user's own folder is
// opened without following links and has to belong to the user, and what is at
// the end has to be the user's socket. macOS cannot connect to a socket that
// was opened that way, only to a path, which may have been swapped since. So
// before a byte is sent, the process that answered has to belong to the user
// too: whatever a swapped path led to, it is either theirs or not spoken to.
//
// Built on Linux as well only so that the refusals are tested there.

const (
	maxHomes        = 64
	maxHomeNames    = 4096
	maxHomeSockets  = 8 // of one kind, for one user
	firstMacUserUID = 501
)

// homeSocket is a place below a user's folder; a step may have one * in it.
type homeSocket struct {
	name string
	path []string
}

var (
	homeSockets = []homeSocket{
		{"docker", []string{".docker", "run", "docker.sock"}},
		{"docker", []string{".colima", "*", "docker.sock"}},
		{"docker", []string{".config", "colima", "*", "docker.sock"}},
	}
	tempSockets = []homeSocket{{"podman", []string{"T", "podman", "*-api.sock"}}}
)

func homeEnginesIn(homes, temps string, logger *slog.Logger) []containerEngine {
	return homeEngines(homes, temps, firstMacUserUID, logger)
}

func homeEngines(homes, temps string, firstUID uint32, logger *slog.Logger) []containerEngine {
	var out []containerEngine
	users := 0
	look := func(folder string, places []homeSocket) {
		var st unix.Stat_t
		// A link here, or a folder of the system's such as /Users/Shared, is
		// nobody's home.
		if users == maxHomes || unix.Lstat(folder, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid < firstUID {
			return
		}
		uid, found := st.Uid, false
		for _, place := range places {
			for _, sock := range userSockets(folder, uid, place, logger) {
				found = true
				out = append(out, containerEngine{name: place.name, user: accountName(uid), at: sock,
					dial: func(ctx context.Context) (net.Conn, error) { return dialHomeSocket(ctx, folder, sock, uid) }})
			}
		}
		if found {
			users++
		}
	}
	for _, name := range dirNames(homes) {
		look(filepath.Join(homes, name), homeSockets)
	}
	for _, a := range dirNames(temps) {
		for _, b := range dirNames(filepath.Join(temps, a)) {
			look(filepath.Join(temps, a, b), tempSockets)
		}
	}
	return out
}

func dirNames(dir string) []string {
	f, err := os.Open(dir)
	if err != nil {
		return nil
	}
	defer f.Close()
	names, _ := f.Readdirnames(maxHomeNames)
	return names
}

// userSockets are the user's sockets that a place names in their folder.
func userSockets(folder string, uid uint32, place homeSocket, logger *slog.Logger) []string {
	paths := [][]string{nil}
	for _, step := range place.path {
		var next [][]string
		for _, p := range paths {
			names := []string{step}
			if before, after, ok := strings.Cut(step, "*"); ok {
				names = nil
				dir, err := openUserDir(folder, p, uid)
				if err != nil {
					continue
				}
				f := os.NewFile(uintptr(dir), folder)
				all, _ := f.Readdirnames(maxHomeNames)
				f.Close()
				for _, n := range all {
					if len(n) >= len(before)+len(after) && strings.HasPrefix(n, before) && strings.HasSuffix(n, after) && len(names) < maxHomeSockets {
						names = append(names, n)
					}
				}
			}
			for _, n := range names {
				next = append(next, append(append([]string(nil), p...), n))
			}
		}
		paths = next
	}
	var out []string
	for _, p := range paths {
		err := checkHomeSocket(folder, p, uid)
		if err == nil {
			out = append(out, filepath.Join(append([]string{folder}, p...)...))
		} else if !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR) {
			logger.Warn("a user's container engine socket was not used", "engine", place.name, "uid", uid, "error", err)
		}
	}
	return out
}

// openUserDir opens a folder below the user's, every step of it a real folder
// that belongs to the user.
func openUserDir(folder string, path []string, uid uint32) (int, error) {
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := unix.Open(folder, flags, 0)
	if err != nil {
		return -1, err
	}
	for i := 0; ; i++ {
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			unix.Close(fd)
			return -1, err
		}
		if st.Uid != uid {
			unix.Close(fd)
			return -1, fmt.Errorf("%s belongs to uid %d", filepath.Join(append([]string{folder}, path[:i]...)...), st.Uid)
		}
		if i == len(path) {
			return fd, nil
		}
		next, err := unix.Openat(fd, path[i], flags, 0)
		unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
}

func checkHomeSocket(folder string, path []string, uid uint32) error {
	dir, err := openUserDir(folder, path[:len(path)-1], uid)
	if err != nil {
		return err
	}
	defer unix.Close(dir)
	name := path[len(path)-1]
	var st unix.Stat_t
	if err := unix.Fstatat(dir, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return fmt.Errorf("%s is not a socket", name)
	}
	if st.Uid != uid {
		return fmt.Errorf("%s belongs to uid %d", name, st.Uid)
	}
	return nil
}

func dialHomeSocket(ctx context.Context, folder, sock string, uid uint32) (net.Conn, error) {
	rel, err := filepath.Rel(folder, sock)
	if err != nil {
		return nil, err
	}
	if err := checkHomeSocket(folder, strings.Split(rel, "/"), uid); err != nil {
		return nil, err
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		return nil, err
	}
	if err := peerIs(conn, uid); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// peerIs checks whose process is at the other end of a connection.
func peerIs(conn net.Conn, uid uint32) error {
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		return err
	}
	var peer uint32
	cerr := raw.Control(func(fd uintptr) { peer, err = socketPeer(int(fd)) })
	if err := errors.Join(err, cerr); err != nil {
		return err
	}
	if peer != uid {
		return fmt.Errorf("the process listening belongs to uid %d", peer)
	}
	return nil
}

func accountName(uid uint32) string {
	id := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(id); err == nil && u.Username != "" {
		return u.Username
	}
	return "uid " + id
}
