//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"context"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// collectPostureLinux: firewall from whichever front end is installed,
// encryption from the block-device tree, no antimalware or application
// control model (reported as "none", not as "off", because a Linux box
// without ClamAV is not misconfigured).
func collectPosturePlatform(ctx context.Context) proto.SecurityPosture {
	p := proto.SecurityPosture{FirewallEngine: "none", EncryptionEngine: "none", AntivirusEngine: "none", AppControlEngine: "none", AppControlMode: "off"}
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	run := func(name string, args ...string) (string, error) {
		out, err := exec.CommandContext(cctx, name, args...).CombinedOutput()
		return string(out), err
	}
	if _, err := exec.LookPath("ufw"); err == nil {
		p.FirewallEngine = "ufw"
		out, _ := run("ufw", "status")
		p.FirewallEnabled = strings.Contains(out, "Status: active")
	} else if _, err := exec.LookPath("firewall-cmd"); err == nil {
		p.FirewallEngine = "firewalld"
		out, _ := run("firewall-cmd", "--state")
		p.FirewallEnabled = strings.TrimSpace(out) == "running"
	} else if _, err := exec.LookPath("nft"); err == nil {
		p.FirewallEngine = "nftables"
		out, _ := run("nft", "list", "ruleset")
		// A ruleset with any chain that has a hook is a live firewall; an
		// empty ruleset means nftables is installed and doing nothing.
		p.FirewallEnabled = strings.Contains(out, "hook ")
	} else if _, err := exec.LookPath("iptables"); err == nil {
		p.FirewallEngine = "iptables"
		out, _ := run("iptables", "-S")
		p.FirewallEnabled = strings.Contains(out, "-P INPUT DROP") || strings.Contains(out, "-A INPUT")
	}
	if out, err := run("lsblk", "-rno", "TYPE,MOUNTPOINT"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader([]byte(out)))
		var vols []proto.VolumeEncryption
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) < 1 {
				continue
			}
			mount := ""
			if len(f) > 1 {
				mount = f[1]
			}
			if f[0] == "crypt" {
				p.EncryptionEngine = "luks"
				vols = append(vols, proto.VolumeEncryption{Mount: mount, Status: "FullyEncrypted", ProtectionOn: true, Method: "LUKS", Percent: 100})
				if mount == "/" {
					p.OSVolumeEncrypted = true
				}
			}
		}
		if !p.OSVolumeEncrypted && p.EncryptionEngine == "luks" {
			p.OSVolumeEncrypted = rootOnCrypt(run)
		}
		p.Volumes = vols
	}
	return p
}

// rootOnCrypt says whether the root filesystem lies on an encrypted device,
// directly or further down. lsblk's own mount column does not tell: on LVM
// over LUKS "/" is on a child of the encrypted device, and of a btrfs with
// several subvolumes it names only one mount, often /home.
func rootOnCrypt(run func(name string, args ...string) (string, error)) bool {
	source, err := run("findmnt", "-nvo", "SOURCE", "/")
	if source = strings.TrimSpace(source); err != nil || !strings.HasPrefix(source, "/dev/") {
		return false
	}
	// -s lists the device and everything under it.
	types, err := run("lsblk", "-nsro", "TYPE", source)
	return err == nil && slices.Contains(strings.Fields(types), "crypt")
}
