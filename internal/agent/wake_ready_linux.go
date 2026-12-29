//go:build linux

package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/mustra-dev/mustra/internal/proto"
)

// wakeReadiness asks each wired card's driver for its Wake-on flags, with
// the ioctl the ethtool program uses, so that program need not be there.
func wakeReadiness(context.Context) map[string]string {
	ready := map[string]string{}
	for _, name := range wiredCards("/sys/class/net") {
		ready[name] = proto.WakeArmedUnknown
		// Fails without CAP_NET_ADMIN, and on drivers that do not answer
		// (most virtual ones): neither says how the card is set.
		if supported, enabled, err := ethtoolWake(name); err == nil {
			ready[name] = ethtoolWakeState(supported, enabled)
		}
	}
	return ready
}

// wiredCards are the Ethernet interfaces backed by a device: not bridges,
// bonds, containers' interfaces, wireless or mobile broadband.
func wiredCards(root string) []string {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		dir := filepath.Join(root, e.Name())
		exists := func(f string) bool { _, err := os.Stat(filepath.Join(dir, f)); return err == nil }
		kind, _ := os.ReadFile(filepath.Join(dir, "type"))
		uevent, _ := os.ReadFile(filepath.Join(dir, "uevent"))
		if strings.TrimSpace(string(kind)) != "1" || !exists("device") || exists("wireless") || exists("phy80211") ||
			strings.Contains(string(uevent), "DEVTYPE=wlan") || strings.Contains(string(uevent), "DEVTYPE=wwan") {
			continue
		}
		out = append(out, e.Name())
	}
	return out
}

func ethtoolWake(name string) (supported, enabled uint32, err error) {
	// struct ethtool_wolinfo.
	info := struct {
		cmd, supported, wolopts uint32
		sopass                  [6]byte
		_                       [2]byte
	}{cmd: unix.ETHTOOL_GWOL}
	// struct ifreq, whose union here holds a pointer to the above.
	req := struct {
		name [unix.IFNAMSIZ]byte
		data unsafe.Pointer
		_    [16]byte
	}{data: unsafe.Pointer(&info)}
	if len(name) >= unix.IFNAMSIZ {
		return 0, 0, unix.EINVAL
	}
	copy(req.name[:], name)
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return 0, 0, err
	}
	defer unix.Close(fd)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&req))); errno != 0 {
		return 0, 0, errno
	}
	return info.supported, info.wolopts, nil
}
