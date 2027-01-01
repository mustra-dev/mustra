//go:build darwin

package agent

import (
	"os/exec"
	"strings"
)

// interactiveUser is who owns the Mac's display. The agent runs as root,
// so its own account says nothing about the person looking at the window.
func interactiveUser() string {
	out, err := exec.Command("/usr/bin/stat", "-f", "%Su", "/dev/console").Output()
	if err != nil {
		return ""
	}
	return macPerson(strings.TrimSpace(string(out)))
}
