package agent

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// collectSecurityPosture reports the endpoint's own protective controls:
// firewall, disk encryption, antimalware, application control. Each OS
// answers with what it has; a control the platform does not model reports
// engine "none" rather than a guess, and a probe that fails lands in
// Errors rather than reading as "off".
//
// Published as a one-row list so group rules and Interact can address the
// fields directly (security_posture.firewall_enabled), the same shape the
// hardware sensor uses.
func collectSecurityPosture(ctx context.Context) ([]proto.SecurityPosture, error) {
	return []proto.SecurityPosture{collectPosturePlatform(ctx)}, nil
}

// shadowModes are the values of the RDS Shadow setting.
var shadowModes = map[int]string{
	0: "off", 1: "control_with_consent", 2: "control_without_consent",
	3: "view_with_consent", 4: "view_without_consent",
}

// shadowState reads the Shadow value and its surroundings into whether a
// shadow request can reach the signed-in session. The firewall rule is
// needed unless the firewall is off on every profile (firewallActive is
// false only then).
func shadowState(value int, source string, firewallRule, service, firewallActive bool) *proto.RemoteShadowState {
	st := &proto.RemoteShadowState{Mode: shadowModes[value], Source: source, FirewallRule: firewallRule, Service: service}
	if st.Mode == "" {
		st.Mode = "off"
	}
	switch {
	case st.Mode == "off":
		st.Reason = "shadowing is turned off (Shadow = 0)"
	case !service:
		st.Reason = "the Remote Desktop service (TermService) is not running"
	case firewallActive && !firewallRule:
		st.Reason = "the Remote Desktop - Shadow (TCP-In) firewall rule is off"
	default:
		st.Ready = true
	}
	return st
}

// macFirewallOn reads socketfilterfw --getglobalstate. With "Block all
// incoming connections" its sentence does not say "enabled", but that it
// blocks "all non-essential incoming connections"; not every macOS adds the
// state number.
func macFirewallOn(out string) bool {
	return strings.Contains(out, "enabled") || strings.Contains(out, "all non-essential incoming")
}

var fileVaultPercent = regexp.MustCompile(`Percent completed = (\d{1,3})`)

// fileVaultVolume reads fdesetup status. FileVault "is On" from the moment
// it is switched on, while the disk is still being encrypted; a second line
// then says how far it got. Percent is the share of the disk that is
// encrypted, as BitLocker reports it, so it falls while decrypting.
func fileVaultVolume(out string) proto.VolumeEncryption {
	v := proto.VolumeEncryption{Mount: "/", Type: "os", Method: "FileVault", Status: "FullyDecrypted",
		ProtectionOn: strings.Contains(out, "FileVault is On")}
	done := 0
	if m := fileVaultPercent.FindStringSubmatch(out); m != nil {
		done, _ = strconv.Atoi(m[1])
		done = min(done, 100)
	}
	switch {
	case strings.Contains(out, "Encryption in progress"):
		v.Status, v.Percent = "EncryptionInProgress", done
	case strings.Contains(out, "Decryption in progress"):
		v.Status, v.Percent = "DecryptionInProgress", 100-done
	case v.ProtectionOn:
		v.Status, v.Percent = "FullyEncrypted", 100
	}
	return v
}
