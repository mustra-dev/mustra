//go:build !linux && !windows && !darwin

package agent

import "context"

func sampleUnits(context.Context) (map[string]unitState, error) {
	return nil, errUnitsUnsupported
}
