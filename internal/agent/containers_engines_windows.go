package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// Docker on Windows answers on a named pipe. Any local user can create a pipe
// of that name while Docker is not running, and the agent is SYSTEM. So the
// pipe is opened so that whoever serves it cannot act as the agent, and its
// owner decides whose engine it is: the host's when Windows says an
// administrator made it, otherwise that user's.

const dockerPipe = `\\.\pipe\docker_engine`

func platformEngines(logger *slog.Logger) []containerEngine {
	return pipeEngine(dockerPipe, logger)
}

func pipeEngine(path string, logger *slog.Logger) []containerEngine {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	h, err := openPipe(ctx, path)
	if err != nil {
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
			logger.Warn("Docker's named pipe could not be opened", "error", err)
		}
		return nil
	}
	owner, err := pipeOwner(h)
	windows.CloseHandle(h)
	if err != nil {
		logger.Warn("Docker's named pipe was not used: its owner is not known", "error", err)
		return nil
	}
	return []containerEngine{{name: "docker", user: pipeUser(owner), at: path,
		dial: func(ctx context.Context) (net.Conn, error) {
			h, err := openPipe(ctx, path)
			if err != nil {
				return nil, err
			}
			// The pipe may have been replaced since its owner was read.
			now, err := pipeOwner(h)
			if err != nil || !now.Equals(owner) {
				windows.CloseHandle(h)
				return nil, errors.Join(errors.New("the named pipe changed hands"), err)
			}
			return pipeConn{os.NewFile(uintptr(h), path)}, nil
		}}}
}

// openPipe opens the client end for overlapped I/O, which os.File needs for
// deadlines. SECURITY_ANONYMOUS keeps the server from impersonating us.
func openPipe(ctx context.Context, path string) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	for {
		h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OVERLAPPED|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_ANONYMOUS, 0)
		if err == nil {
			return h, nil
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return 0, err
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func pipeOwner(h windows.Handle) (*windows.SID, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, err
	}
	if owner == nil {
		return nil, errors.New("no owner")
	}
	return owner.Copy()
}

// pipeUser is "" for an engine only an administrator could have started.
func pipeUser(owner *windows.SID) string {
	if owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return ""
	}
	if name, domain, _, err := owner.LookupAccount(""); err == nil && name != "" {
		return fmt.Sprintf(`%s\%s`, domain, name)
	}
	return owner.String()
}

// pipeConn is a pipe's client end as a net.Conn.
type pipeConn struct{ *os.File }

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

func (c pipeConn) LocalAddr() net.Addr  { return pipeAddr(c.Name()) }
func (c pipeConn) RemoteAddr() net.Addr { return pipeAddr(c.Name()) }
