package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Whether Group Policy lets the quarantine work on Windows. Policy can make
// the firewall ignore local rules, which is what the quarantine is made of,
// or turn a profile off. The rules then install without an error and block
// nothing, and the check that mustra is still reachable passes because
// everything is. So this is asked before anything is changed, and again
// while the quarantine is in force.

// errFirewallPolicy marks a quarantine that policy keeps from working.
var errFirewallPolicy = errors.New("Group Policy overrides the local firewall")

// winFirewallState is what winFirewallStateScript prints. A part that could
// not be read is nil, with the reason in Errors.
type winFirewallState struct {
	// Current is INetFwPolicy2::CurrentProfileTypes, the profiles in use:
	// 1 domain, 2 private, 4 public.
	Current *int `json:"Current"`
	// Profiles are the resultant settings (the ActiveStore).
	Profiles []winActiveProfile `json:"Profiles"`
	// Policy are the values Group Policy wrote, by registry key.
	Policy []winPolicyKey `json:"Policy"`
	// Blocks counts the quarantine's enabled block rules.
	Blocks int      `json:"Blocks"`
	Errors []string `json:"Errors"`
}

type winActiveProfile struct {
	Name                    string `json:"Name"`
	Enabled                 string `json:"Enabled"`
	DefaultInboundAction    string `json:"DefaultInboundAction"`
	DefaultOutboundAction   string `json:"DefaultOutboundAction"`
	AllowLocalFirewallRules string `json:"AllowLocalFirewallRules"`
}

type winPolicyKey struct {
	Key            string `json:"Key"`
	Merge          *int64 `json:"Merge"`          // AllowLocalPolicyMerge
	EnableFirewall *int64 `json:"EnableFirewall"` // nil: not set by policy
}

// winFirewallStateScript reads the state; every part on its own, so one
// failing leaves the others. The registry values and which keys apply are
// [MS-GPFAS] 2.2.3, 2.2.3.1 and 2.2.3.13.
const winFirewallStateScript = `$ErrorActionPreference = 'Stop'
$e = @(); $current = $null; $profiles = $null; $policy = $null; $blocks = 0
try { $current = [int](New-Object -ComObject HNetCfg.FwPolicy2).CurrentProfileTypes } catch { $e += "profiles in use: $($_.Exception.Message)" }
try { $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
  [pscustomobject]@{ Name = "$($_.Name)"; Enabled = "$($_.Enabled)"; DefaultInboundAction = "$($_.DefaultInboundAction)"
    DefaultOutboundAction = "$($_.DefaultOutboundAction)"; AllowLocalFirewallRules = "$($_.AllowLocalFirewallRules)" } }) } catch { $e += "active profiles: $($_.Exception.Message)" }
try { $policy = @(foreach ($k in 'DomainProfile', 'PrivateProfile', 'PublicProfile', 'StandardProfile') {
  $p = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$k"
  if (Test-Path -LiteralPath $p) { $v = Get-ItemProperty -LiteralPath $p
    [pscustomobject]@{ Key = $k; Merge = $v.AllowLocalPolicyMerge; EnableFirewall = $v.EnableFirewall } } }) } catch { $e += "firewall policy: $($_.Exception.Message)" }
$blocks = @(Get-NetFirewallRule -Group 'Mustra Quarantine' -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Block' }).Count
[Console]::OutputEncoding = [Text.Encoding]::UTF8
ConvertTo-Json -Compress -Depth 4 -InputObject ([pscustomobject]@{ Current = $current; Profiles = $profiles; Policy = $policy; Blocks = $blocks; Errors = $e })`

func parseWinFirewallState(out string) (winFirewallState, error) {
	var s winFirewallState
	if err := json.Unmarshal([]byte(strings.TrimPrefix(strings.TrimSpace(out), "\ufeff")), &s); err != nil {
		return s, fmt.Errorf("reading the firewall's state: %w", err)
	}
	return s, nil
}

var winProfileNames = []string{"Domain", "Private", "Public"}

// inUse is the profiles the quarantine has to work on: those in use, or all
// of them when Windows does not say.
func (s winFirewallState) inUse() []string {
	var out []string
	if s.Current != nil {
		for i, name := range winProfileNames {
			if *s.Current&(1<<i) != 0 {
				out = append(out, name)
			}
		}
	}
	if len(out) == 0 {
		return winProfileNames
	}
	return out
}

func (s winFirewallState) policy(key string) *winPolicyKey {
	for i := range s.Policy {
		if s.Policy[i].Key == key {
			return &s.Policy[i]
		}
	}
	return nil
}

// overridden says how policy keeps the quarantine from working on a
// profile, or "".
func (s winFirewallState) overridden(profile string) string {
	key := s.policy(profile + "Profile")
	if key == nil && profile != "Domain" && s.policy("PrivateProfile") == nil && s.policy("PublicProfile") == nil {
		// Policy written for older versions of Windows applies to both.
		key = s.policy("StandardProfile")
	}
	const ignores = "Group Policy makes the firewall ignore local rules on the %s profile"
	if key != nil && key.Key != "StandardProfile" && key.Merge != nil && *key.Merge == 0 {
		return fmt.Sprintf(ignores, profile)
	}
	if key != nil && key.EnableFirewall != nil && *key.EnableFirewall == 0 {
		return fmt.Sprintf("Group Policy turns the firewall off on the %s profile", profile)
	}
	// The resultant setting covers policy that is not in those keys, such as
	// a device management server's.
	for _, p := range s.Profiles {
		if p.Name == profile && p.AllowLocalFirewallRules == "False" {
			return fmt.Sprintf(ignores, profile)
		}
	}
	return ""
}

// check returns errFirewallPolicy with the reason when policy overrides a
// profile in use, and otherwise what an operator should know: a profile not
// in use that would, or what could not be read.
func (s winFirewallState) check() (note string, err error) {
	inUse := s.inUse()
	var bad, later []string
	for _, p := range winProfileNames {
		why := s.overridden(p)
		switch {
		case why == "":
		case slices.Contains(inUse, p):
			bad = append(bad, why)
		default:
			later = append(later, why)
		}
	}
	if len(bad) > 0 {
		return "", fmt.Errorf("%w: %s, so the quarantine's rules would block nothing", errFirewallPolicy, strings.Join(bad, "; "))
	}
	var notes []string
	if len(later) > 0 {
		notes = append(notes, strings.Join(later, "; ")+", which is not in use now: on such a network the quarantine would not hold")
	}
	if len(s.Errors) > 0 {
		notes = append(notes, winPolicyUnread(strings.Join(s.Errors, "; ")))
	}
	return strings.Join(notes, ". "), nil
}

func winPolicyUnread(why string) string {
	return "Whether Group Policy lets the rules take effect could not be fully checked (" + truncateString(why, 400) + ")"
}

// present: the block rules are there, the profiles in use are on and block
// by default, and policy lets the rules count.
func (s winFirewallState) present() bool {
	if _, err := s.check(); err != nil {
		return false
	}
	if s.Blocks < 8 {
		return false
	}
	inUse := s.inUse()
	for _, p := range s.Profiles {
		if slices.Contains(inUse, p.Name) && (p.Enabled != "True" || p.DefaultInboundAction != "Block" || p.DefaultOutboundAction != "Block") {
			return false
		}
	}
	return true
}
