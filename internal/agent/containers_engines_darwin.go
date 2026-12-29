package agent

import (
	"log/slog"

	"golang.org/x/sys/unix"
)

// The folders people's own engines are looked for in: everybody's home, and
// the temporary folders macOS gives each user (/var links to /private/var).
const (
	macHomes = "/Users"
	macTemps = "/private/var/folders"
)

func platformEngines(logger *slog.Logger) []containerEngine {
	return homeEnginesIn(macHomes, macTemps, logger)
}

func socketPeer(fd int) (uint32, error) {
	cred, err := unix.GetsockoptXucred(fd, unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}
