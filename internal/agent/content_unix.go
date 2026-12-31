//go:build !windows

package agent

import (
	"os"

	"golang.org/x/sys/unix"
)

// openNoWait opens a file for reading without waiting for the other end of a
// pipe that was put there.
func openNoWait(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NONBLOCK, 0)
}
