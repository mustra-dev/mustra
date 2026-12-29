//go:build !windows

package agent

import "testing"

func canQuarantine(*testing.T) bool { return true }
