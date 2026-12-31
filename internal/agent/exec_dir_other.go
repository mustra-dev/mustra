//go:build !linux

package agent

// mountedNoExec: only Linux hardening guides mount the temporary folder so.
var mountedNoExec = func(string) bool { return false }
