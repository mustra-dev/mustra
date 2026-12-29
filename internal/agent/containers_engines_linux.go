package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/user"
	"strconv"

	"golang.org/x/sys/unix"
)

// Rootless Docker and Podman listen in their user's runtime directory. That
// directory is the user's to change, and the agent is root: a link there
// could lead it to connect to any socket on the host. So every step below the
// runtime directory is opened without following links, what is there must be
// a socket that belongs to the user, and so must the process listening on it.

const (
	userRuntimeDir     = "/run/user"
	maxRuntimeUsers    = 64
	maxRuntimeDirNames = 4096
)

var userEngineSockets = []struct {
	name string
	path []string
}{
	{"docker", []string{"docker.sock"}},
	{"podman", []string{"podman", "podman.sock"}},
}

func platformEngines(logger *slog.Logger) []containerEngine {
	return userEnginesIn(userRuntimeDir, logger)
}

func userEnginesIn(root string, logger *slog.Logger) []containerEngine {
	dir, err := os.Open(root)
	if err != nil {
		return nil
	}
	defer dir.Close()
	names, _ := dir.Readdirnames(maxRuntimeDirNames)
	var out []containerEngine
	users := 0
	for _, name := range names {
		id, err := strconv.ParseUint(name, 10, 32)
		if err != nil || strconv.FormatUint(id, 10) != name {
			continue
		}
		uid := uint32(id)
		found := false
		for _, s := range userEngineSockets {
			fd, err := openUserSocket(root, uid, s.path)
			if err != nil {
				if !errors.Is(err, unix.ENOENT) {
					logger.Warn("a user's container engine socket was not used", "engine", s.name, "uid", uid, "error", err)
				}
				continue
			}
			unix.Close(fd)
			found = true
			out = append(out, containerEngine{name: s.name, user: accountName(uid), at: root + "/" + name,
				dial: func(ctx context.Context) (net.Conn, error) { return dialUserSocket(ctx, root, uid, s.path) }})
		}
		if found {
			if users++; users == maxRuntimeUsers {
				break
			}
		}
	}
	return out
}

func accountName(uid uint32) string {
	id := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(id); err == nil && u.Username != "" {
		return u.Username
	}
	return "uid " + id
}

// openUserSocket opens (without connecting) the socket at path under the
// user's runtime directory, or says why it is not one of theirs.
func openUserSocket(root string, uid uint32, path []string) (int, error) {
	fd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	steps := append([]string{strconv.FormatUint(uint64(uid), 10)}, path...)
	for i, step := range steps {
		flags := unix.O_PATH | unix.O_NOFOLLOW | unix.O_CLOEXEC
		if i < len(steps)-1 {
			flags |= unix.O_DIRECTORY
		}
		next, err := unix.Openat(fd, step, flags, 0)
		unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			unix.Close(fd)
			return -1, err
		}
		if st.Uid != uid {
			unix.Close(fd)
			return -1, fmt.Errorf("%s belongs to uid %d", step, st.Uid)
		}
		if i == len(steps)-1 && st.Mode&unix.S_IFMT != unix.S_IFSOCK {
			unix.Close(fd)
			return -1, fmt.Errorf("%s is not a socket", step)
		}
	}
	return fd, nil
}

func dialUserSocket(ctx context.Context, root string, uid uint32, path []string) (net.Conn, error) {
	fd, err := openUserSocket(root, uid, path)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	// Through the descriptor, so it is the socket just checked and not
	// whatever has the name by now.
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", "/proc/self/fd/"+strconv.Itoa(fd))
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err == nil {
		cerr := raw.Control(func(s uintptr) { cred, err = unix.GetsockoptUcred(int(s), unix.SOL_SOCKET, unix.SO_PEERCRED) })
		err = errors.Join(err, cerr)
	}
	if err == nil && cred.Uid != uid {
		err = fmt.Errorf("the process listening belongs to uid %d", cred.Uid)
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}
