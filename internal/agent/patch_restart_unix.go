//go:build !windows

package agent

import (
	"context"
	"os"
	"os/exec"
	"strconv"
	"syscall"
)

// Variables only for tests.
var shutdownPath, rebootPath = "/sbin/shutdown", "/sbin/reboot"

// scheduleRestart is shutdown(8)'s own countdown on Linux and macOS; the
// message goes to every signed-in terminal. Alpine has no shutdown, only
// BusyBox's reboot: there the countdown is a process of its own, which
// outlives the job that asked for it.
func scheduleRestart(ctx context.Context, minutes int, msg string) error {
	if _, err := os.Stat(shutdownPath); !os.IsNotExist(err) {
		return exec.CommandContext(ctx, shutdownPath, "-r", "+"+strconv.Itoa(minutes), msg).Run()
	}
	if _, err := os.Stat(rebootPath); err != nil {
		return err
	}
	cmd := exec.Command("/bin/sh", "-c", `sleep "$1"; exec "$2"`, "sh", strconv.Itoa(minutes*60), rebootPath)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}
