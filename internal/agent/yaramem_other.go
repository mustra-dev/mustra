//go:build !linux && !windows

package agent

import (
	"errors"
	"runtime"
)

func memoryScanSupported() error {
	return errors.New("scanning process memory is not supported on " + runtime.GOOS +
		": reading another process's memory needs a debugger entitlement the agent does not have; scan the programs' files instead")
}

func neverRead(string) string { return "" }

func openProcMemory(int32) (procMemory, error) { return nil, memoryScanSupported() }
