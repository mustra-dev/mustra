//go:build !linux && !windows && !darwin

package agent

import (
	"context"
	"errors"
	"time"
)

func platformStability() stabilitySources {
	none := errors.New("not collected on this system")
	return stabilitySources{
		crashes: func(context.Context, time.Time, time.Time, map[string]int64) (stabilityReading, error) {
			return stabilityReading{}, none
		},
		restarts: func(context.Context, time.Time, time.Time) (stabilityReading, error) { return stabilityReading{}, none },
		bootID:   func() string { return "" },
		bootTime: systemBootTime,
	}
}
