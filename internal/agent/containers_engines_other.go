//go:build !linux && !windows && !darwin

package agent

import "log/slog"

func platformEngines(*slog.Logger) []containerEngine { return nil }
