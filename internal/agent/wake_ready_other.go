//go:build !linux && !windows && !darwin

package agent

import "context"

// wakeReadiness: not read here, so the server shows it as unknown.
func wakeReadiness(context.Context) map[string]string { return nil }
