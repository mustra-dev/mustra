//go:build !linux && !windows

package agent

import "log/slog"

func platformEngines(*slog.Logger) []containerEngine { return nil }
