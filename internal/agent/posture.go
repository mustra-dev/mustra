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

// postureScript is the Windows probe. Each part is its own try/catch so one
// missing module (BitLocker on a Home edition, say) does not blank the
// others.
//
// The firewall is read from the active store, what Windows applies once
// Group Policy is merged in. Without a store the cmdlet answers with the
// machine's own settings, which a policy overrides without changing them.
// AppLocker is read the same way: -Effective is the machine's own policy
// merged with the ones from Group Policy, -Local leaves those out.
const postureScript = psUTF8Output + `
$ErrorActionPreference = 'Stop'
$out = [ordered]@{ errors = @() }
try {
  $profiles = Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { [ordered]@{ name = $_.Name; enabled = [bool]$_.Enabled; default_inbound = "$($_.DefaultInboundAction)"; default_outbound = "$($_.DefaultOutboundAction)"; log_blocked = [bool]$_.LogBlocked } }
  $out.firewall_profiles = @($profiles)
} catch { $out.errors += "firewall: $($_.Exception.Message)" }
try {
  $vols = Get-BitLockerVolume | ForEach-Object {
    $rp = @($_.KeyProtector | Where-Object KeyProtectorType -eq 'RecoveryPassword')
    [ordered]@{
      mount = $_.MountPoint; type = "$($_.VolumeType)"; status = "$($_.VolumeStatus)"; protection_on = ("$($_.ProtectionStatus)" -eq 'On')
      method = "$($_.EncryptionMethod)"; percent = [int]$_.EncryptionPercentage
      protectors = @($_.KeyProtector | ForEach-Object { "$($_.KeyProtectorType)" })
      recovery_key_ids = @($rp | ForEach-Object { "$($_.KeyProtectorId)" })
      recovery_keys = @($rp | Where-Object { $_.RecoveryPassword } | ForEach-Object { [ordered]@{ key_id = "$($_.KeyProtectorId)"; password = "$($_.RecoveryPassword)" } })
    }
  }
  $out.volumes = @($vols)
} catch { $out.errors += "bitlocker: $($_.Exception.Message)" }
try {
  $st = Get-MpComputerStatus
  $pref = Get-MpPreference
  $age = -1
  if ($st.AntivirusSignatureLastUpdated) { $age = [int]((Get-Date) - $st.AntivirusSignatureLastUpdated).TotalHours }
  $out.defender = [ordered]@{
    service = [bool]$st.AMServiceEnabled; realtime = [bool]$st.RealTimeProtectionEnabled; signature_age_hours = $age
    last_quick_scan = if ($st.QuickScanEndTime) { $st.QuickScanEndTime.ToString('o') } else { '' }
    tamper = [bool]$st.IsTamperProtected; maps = [int]$pref.MAPSReporting
  }
} catch { $out.errors += "defender: $($_.Exception.Message)" }
try {
  $p = [xml](Get-AppLockerPolicy -Effective -Xml)
  $cols = @($p.AppLockerPolicy.RuleCollection | Where-Object { $_ } | ForEach-Object { [ordered]@{ type = "$($_.Type)"; mode = "$($_.EnforcementMode)"; rules = @($_.ChildNodes).Count } })
  $svc = Get-Service AppIDSvc -ErrorAction SilentlyContinue
  $out.applocker = [ordered]@{ collections = $cols; service_running = ($svc -and $svc.Status -eq 'Running') }
} catch { $out.errors += "applocker: $($_.Exception.Message)" }
try {
  $ts = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
  $rdp = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
  $v = (Get-ItemProperty $ts -Name Shadow -ErrorAction SilentlyContinue).Shadow; $src = 'policy'
  if ($null -eq $v) { $v = (Get-ItemProperty $rdp -Name Shadow -ErrorAction SilentlyContinue).Shadow; $src = 'default' }
  if ($null -eq $v) { $v = 1 }
  $rule = @(Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -Direction Inbound -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' -and ($_ | Get-NetFirewallApplicationFilter).Program -like '*RdpSa.exe' })
  $svc = Get-Service TermService -ErrorAction SilentlyContinue
  $out.shadow = [ordered]@{ value = [int]$v; source = $src; firewall_rule = ($rule.Count -gt 0); service = [bool]($svc -and $svc.Status -eq 'Running') }
} catch { $out.errors += "shadow: $($_.Exception.Message)" }
$out | ConvertTo-Json -Depth 6 -Compress`

// appLockerState is the engine and mode for the console. A collection that is
// not configured and has no rules restricts nothing and does not count; one
// that has rules is enforced, as Microsoft documents.
func appLockerState(cols []proto.AppControlCollection, serviceRunning bool) (engine, mode string) {
	enforced, audited := false, false
	for _, c := range cols {
		switch {
		case c.Mode == "AuditOnly":
			audited = true
		case c.Mode == "Enabled", c.Rules > 0:
			enforced = true
		}
	}
	switch {
	case !enforced && !audited:
		return "none", "off"
	case !serviceRunning:
		return "applocker", "off"
	case enforced && audited:
		return "applocker", "mixed"
	case enforced:
		return "applocker", "enforce"
	}
	return "applocker", "audit"
}
