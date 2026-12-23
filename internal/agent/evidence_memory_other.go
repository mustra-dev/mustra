//go:build !linux && !windows

package agent

import (
	"context"
	"errors"
	"runtime"

	"github.com/mustra-dev/mustra/internal/proto"
)

// macOS (and the BSDs) have no supported way for the agent to read another
// process's memory: task_for_pid needs an entitlement Apple grants only to
// debuggers, and System Integrity Protection refuses it for most of the
// processes worth looking at. Saying so is better than a dump that is
// mostly holes.
var errMemoryUnsupported = errors.New("process memory collection is not supported on " + runtime.GOOS +
	": reading another process's memory needs a debugger entitlement the agent does not have; collect the executable and its files instead")

func memoryDumpSupported() error { return errMemoryUnsupported }

func dumpProcessMemory(context.Context, int32, string, string, int64, *proto.EvidenceManifest) (string, error) {
	return "", errMemoryUnsupported
}
