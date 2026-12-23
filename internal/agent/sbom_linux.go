//go:build linux

package agent

import (
	"bufio"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// sbomDefaultRoots: the whole filesystem, less sbomDefaultExcludes. Linux
// software lives anywhere (/opt, /srv, home directories, application
// servers under /var/lib), and the limits bound the cost.
func sbomDefaultRoots() []string { return []string{"/"} }

// sbomDefaultExcludes are kernel and runtime trees, caches and logs, and
// container engines' storage: an image's layers are not software installed
// on this host, and the same layer would be counted once per container.
func sbomDefaultExcludes() []string {
	return []string{"/proc", "/sys", "/dev", "/run", "/tmp", "/var/tmp", "/var/cache", "/var/log", "/boot",
		"/lost+found", "/mnt", "/media", "/snap", "/var/lib/docker", "/var/lib/containerd", "/var/lib/containers",
		"/var/lib/lxc", "/var/lib/lxd", "/var/lib/snapd", "/home/*/.cache", "/root/.cache"}
}

// sbomManagedBy marks what the distribution installed: everything under
// /usr except /usr/local, and the top-level system directories. Those are
// the distribution's packages, already in installed_apps and already
// covered by its own advisories, which track backported fixes the
// upstream version number does not show.
func sbomManagedBy(p string) string {
	if strings.HasPrefix(p, "/usr/") && !strings.HasPrefix(p, "/usr/local/") {
		return "os"
	}
	for _, d := range []string{"/lib/", "/lib64/", "/bin/", "/sbin/"} {
		if strings.HasPrefix(p, d) {
			return "os"
		}
	}
	return ""
}

// sbomSkipFSTypes are filesystems a scan never enters: virtual ones with
// nothing installed on them, and network ones, where a walk is slow, costs
// someone else's server, and finds another machine's software.
var sbomSkipFSTypes = map[string]bool{
	"proc": true, "sysfs": true, "devtmpfs": true, "devpts": true, "tmpfs": true, "cgroup": true, "cgroup2": true,
	"debugfs": true, "tracefs": true, "securityfs": true, "pstore": true, "bpf": true, "configfs": true,
	"fusectl": true, "mqueue": true, "hugetlbfs": true, "binfmt_misc": true, "autofs": true, "rpc_pipefs": true,
	"nsfs": true, "efivarfs": true, "overlay": true, "squashfs": true,
	"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "smbfs": true, "ncpfs": true, "afs": true, "ceph": true,
	"glusterfs": true, "9p": true, "davfs": true, "fuse.sshfs": true, "fuse.rclone": true, "fuse.s3fs": true,
	"fuse.gvfsd-fuse": true, "fuse.glusterfs": true, "fuse.cephfs": true, "lustre": true, "beegfs": true, "gpfs": true,
}

// sbomMountFilter reads the mount table once per scan.
func sbomMountFilter() func(string) bool {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	defer f.Close()
	skip := map[string]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		mp, fstype, ok := parseMountInfo(sc.Text())
		if ok && sbomSkipFSTypes[fstype] && mp != "/" {
			skip[mp] = true
		}
	}
	return func(p string) bool { return skip[p] }
}

// parseMountInfo returns a /proc/self/mountinfo line's mount point and
// filesystem type.
func parseMountInfo(line string) (mountPoint, fsType string, ok bool) {
	fields := strings.Fields(line)
	sep := -1
	for i, f := range fields {
		if f == "-" {
			sep = i
			break
		}
	}
	if len(fields) < 5 || sep < 0 || sep+1 >= len(fields) {
		return "", "", false
	}
	return unescapeMount(fields[4]), fields[sep+1], true
}

// lowerSBOMThreadPriority puts the calling (locked) thread at the lowest
// CPU priority and the idle I/O class, so the scan yields the disk to
// anything else that wants it.
func lowerSBOMThreadPriority() {
	tid := unix.Gettid()
	_ = unix.Setpriority(unix.PRIO_PROCESS, tid, 19)
	const ioprioWhoProcess, ioprioClassIdle, ioprioClassShift = 1, 3, 13
	_, _, _ = unix.Syscall(unix.SYS_IOPRIO_SET, ioprioWhoProcess, uintptr(tid), ioprioClassIdle<<ioprioClassShift)
}
