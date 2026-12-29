package enforcekinds

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Windows Update policy: what Windows' own automatic updates may install,
// for machines where they run next to mustra's patch jobs. Both settings are
// the policy values Group Policy writes; a machine's Group Policy or MDM
// that sets them puts its own back.

const KindWindowsUpdate Kind = "windows_update"

// WindowsUpdateConfig is the form of a Windows Update policy. An empty
// choice is not checked.
type WindowsUpdateConfig struct {
	// FeatureUpdates is hold, to go to Version and no further, or any, for
	// no hold.
	FeatureUpdates string `json:"feature_updates"`
	// Version is the release to hold at, such as 24H2. Windows 10 is held
	// at its last release, 22H2, when this is a later one.
	Version string `json:"version"`
	// Drivers is exclude, to leave them out of Windows' own updates, or
	// include.
	Drivers string `json:"drivers"`
}

func DefaultWindowsUpdate() WindowsUpdateConfig {
	return WindowsUpdateConfig{FeatureUpdates: "hold", Version: "24H2", Drivers: "exclude"}
}

var windowsRelease = regexp.MustCompile(`^(2[0-9]H[12]|1[5-9]\d\d|2004)$`)

const (
	wuPolicyKey = `$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'; `
	wuRead      = wuPolicyKey + "$p = Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue; "
	wuWrite     = "$ErrorActionPreference = 'Stop'; " + wuPolicyKey + "if (-not (Test-Path -LiteralPath $k)) { New-Item -Path $k -Force | Out-Null }; "
)

// wuTarget sets $product and $version to what this machine is held at.
func wuTarget(version string) string {
	t := "$product = if ([int](Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').CurrentBuildNumber -ge 22000) { 'Windows 11' } else { 'Windows 10' }; $version = " + psq(version) + "; "
	if version > "22H2" && strings.Contains(version, "H") {
		t += "if ($product -eq 'Windows 10') { $version = '22H2' }; "
	}
	return t
}

func compileWindowsUpdate(c WindowsUpdateConfig) ([]proto.EnforceSetting, error) {
	var out []proto.EnforceSetting
	add := func(id, severity, name, rule, fix string) {
		out = append(out, proto.EnforceSetting{ID: stableID(KindWindowsUpdate, id), Severity: severity, Name: name,
			Rules: []string{"u:" + rule + " -> r:^ok$"}, RemediateWindows: fix})
	}
	// Windows Home reads neither value, and Windows Server has no feature
	// updates from Windows Update to hold.
	const home = "$e = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion').EditionID; if ($e -like 'Core*') { 'unknown: Windows Home does not follow this policy' } "
	const client = home + "elseif ((Get-CimInstance Win32_OperatingSystem).ProductType -ne 1) { 'unknown: Windows Server gets no feature updates this way' } "
	switch c.FeatureUpdates {
	case "":
	case "hold":
		v := strings.ToUpper(strings.TrimSpace(c.Version))
		if !windowsRelease.MatchString(v) {
			return nil, fmt.Errorf("Windows version %q: use the release name, such as 24H2", c.Version)
		}
		add("feature_updates", "high", "Windows Update goes no further than Windows "+v,
			client+"else { "+wuRead+wuTarget(v)+
				"if ($p.TargetReleaseVersion -eq 1 -and $p.TargetReleaseVersionInfo -eq $version -and $p.ProductVersion -eq $product) { 'ok' } "+
				"else { 'held at: ' + $(if ($p.TargetReleaseVersion -eq 1) { [string]$p.ProductVersion + ' ' + $p.TargetReleaseVersionInfo } else { 'nothing' }) } }",
			wuWrite+wuTarget(v)+
				"New-ItemProperty -LiteralPath $k -Name ProductVersion -PropertyType String -Value $product -Force | Out-Null; "+
				"New-ItemProperty -LiteralPath $k -Name TargetReleaseVersionInfo -PropertyType String -Value $version -Force | Out-Null; "+
				"New-ItemProperty -LiteralPath $k -Name TargetReleaseVersion -PropertyType DWord -Value 1 -Force | Out-Null")
	case "any":
		add("feature_updates", "medium", "Windows Update is not held at a Windows version",
			client+"else { "+wuRead+"if ($p.TargetReleaseVersion -eq 1) { 'held at: ' + $p.ProductVersion + ' ' + $p.TargetReleaseVersionInfo } else { 'ok' } }",
			wuWrite+"Remove-ItemProperty -LiteralPath $k -Name TargetReleaseVersion, TargetReleaseVersionInfo, ProductVersion -ErrorAction SilentlyContinue")
	default:
		return nil, fmt.Errorf("feature updates are held (hold), not held (any) or not checked")
	}
	switch c.Drivers {
	case "":
	case "exclude":
		add("drivers", "medium", "Windows Update leaves drivers out",
			home+"else { "+wuRead+"if ($p.ExcludeWUDriversInQualityUpdate -eq 1) { 'ok' } else { 'drivers are included' } }",
			wuWrite+"New-ItemProperty -LiteralPath $k -Name ExcludeWUDriversInQualityUpdate -PropertyType DWord -Value 1 -Force | Out-Null")
	case "include":
		add("drivers", "medium", "Windows Update includes drivers",
			home+"else { "+wuRead+"if ($p.ExcludeWUDriversInQualityUpdate -eq 1) { 'drivers are left out' } else { 'ok' } }",
			wuWrite+"Remove-ItemProperty -LiteralPath $k -Name ExcludeWUDriversInQualityUpdate -ErrorAction SilentlyContinue")
	default:
		return nil, fmt.Errorf("drivers are left out (exclude), included (include) or not checked")
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("choose what the policy holds: feature updates, drivers or both")
	}
	return out, nil
}
