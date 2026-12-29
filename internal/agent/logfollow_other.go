//go:build !windows && !linux

package agent

import (
	"context"
	"runtime"
)

const recorderOS = runtime.GOOS

// follow is never called: no log source exists for these systems.
func (l *logReader) follow(context.Context) {}
