//go:build linux

package agent

import (
	"bufio"
	"bytes"
	"context"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// nftFiltersInput reports whether a ruleset (nft list ruleset) does anything
// to what comes in: a chain on the input hook that drops by default or has a
// rule, as the iptables check asks. Any hook at all is not enough: Docker adds
// its own for forwarding, and Debian's stock file has an input chain that
// accepts everything.
func nftFiltersInput(ruleset string) bool {
	input := false // inside a chain on the input hook
	for _, line := range strings.Split(ruleset, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "comment "):
		case strings.HasPrefix(line, "chain "), line == "}":
			input = false
		case strings.HasPrefix(line, "type filter hook "):
			if input = strings.HasPrefix(line, "type filter hook input "); input && strings.Contains(line, "policy drop;") {
				return true
			}
		case input:
			return true
		}
	}
	return false
}

// A rule that refuses whatever the ones before it let through.
var (
	nftRefusesRest      = regexp.MustCompile(`^(counter packets \d+ bytes \d+ )?(log .*)?(drop|reject)( with .*)?$`)
	iptablesRefusesRest = regexp.MustCompile(`(?m)^(-P INPUT DROP|-A INPUT -j (DROP|REJECT)\b.*)$`)
)

// nftRefusesInput is stricter than nftFiltersInput: what no rule allows is
// refused. Programs like fail2ban and Tailscale add single rules of their own.
func nftRefusesInput(ruleset string) bool {
	input := false
	for _, line := range strings.Split(ruleset, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "chain "), line == "}":
			input = false
		case strings.HasPrefix(line, "type filter hook "):
			if input = strings.HasPrefix(line, "type filter hook input "); input && strings.Contains(line, "policy drop;") {
				return true
			}
		case input && nftRefusesRest.MatchString(line):
			return true
		}
	}
	return false
}

// linuxFirewall is the firewall in use, or else the first one installed. ufw
// comes with Ubuntu and firewalld with Red Hat, and both stay installed,
// switched off, where the administrator uses another.
func linuxFirewall(run func(name string, args ...string) (string, error)) (engine string, enabled bool) {
	has := func(name string) bool { _, err := exec.LookPath(name); return err == nil }
	engine = "none"
	if has("ufw") {
		engine = "ufw"
		if out, _ := run("ufw", "status"); strings.Contains(out, "Status: active") {
			return engine, true
		}
	}
	if has("firewall-cmd") {
		if out, _ := run("firewall-cmd", "--state"); strings.TrimSpace(out) == "running" {
			return "firewalld", true
		}
		if engine == "none" {
			engine = "firewalld"
		}
	}
	switch {
	case has("nft"):
		out, _ := run("nft", "list", "ruleset")
		if engine == "none" {
			return "nftables", nftFiltersInput(out)
		}
		if nftRefusesInput(out) {
			return "nftables", true
		}
	case has("iptables"):
		out, _ := run("iptables", "-S")
		if engine == "none" {
			return "iptables", strings.Contains(out, "-P INPUT DROP") || strings.Contains(out, "-A INPUT")
		}
		if iptablesRefusesRest.MatchString(out) {
			return "iptables", true
		}
	}
	return engine, false
}

// collectPostureLinux: firewall from whichever front end is in use,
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
	p.FirewallEngine, p.FirewallEnabled = linuxFirewall(run)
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
