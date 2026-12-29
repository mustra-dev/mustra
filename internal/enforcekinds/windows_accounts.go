package enforcekinds

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Windows account policy: password and lockout rules for local accounts,
// and advanced audit subcategories, for machines no Group Policy reaches.
//
// Both are read from what secedit and auditpol export, whose keys and
// numbers are the same in every display language; what the two print is
// translated. A value stricter than the policy asks for passes, and a fix
// writes only what failed. On a domain controller these are the domain's
// own rules, so it answers unknown and is never changed.

const KindWindowsAccounts Kind = "windows_accounts"

// WindowsAccountsConfig is the form of a Windows account policy. A number
// left out is not checked.
type WindowsAccountsConfig struct {
	MinLength  *int `json:"min_length,omitempty"` // 1 to 14 characters
	Complexity bool `json:"complexity"`
	History    *int `json:"history,omitempty"`      // 1 to 24 passwords remembered
	MaxAgeDays *int `json:"max_age_days,omitempty"` // 0 is never expires, else at most 999
	MinAgeDays *int `json:"min_age_days,omitempty"` // 1 to 998
	// LockoutThreshold is how many wrong passwords lock an account, 1 to
	// 999. The two times apply only with it.
	LockoutThreshold *int `json:"lockout_threshold,omitempty"`
	// LockoutMinutes is how long; 0 is until an administrator unlocks it.
	LockoutMinutes int `json:"lockout_minutes"`
	// LockoutResetMinutes is after how long the count starts again.
	LockoutResetMinutes int `json:"lockout_reset_minutes"`
	// Audit maps an audit subcategory to success, failure, both or none.
	Audit map[string]string `json:"audit"`
}

func DefaultWindowsAccounts() WindowsAccountsConfig {
	n := func(v int) *int { return &v }
	return WindowsAccountsConfig{
		MinLength: n(14), Complexity: true, History: n(24), MaxAgeDays: n(365), MinAgeDays: n(1),
		LockoutThreshold: n(10), LockoutMinutes: 15, LockoutResetMinutes: 15,
		Audit: map[string]string{
			"credential_validation": "both", "user_account_management": "both", "security_group_management": "success",
			"logon": "both", "account_lockout": "failure", "special_logon": "success",
			"process_creation": "success", "audit_policy_change": "success",
		},
	}
}

// AuditSubcategory is one entry of the audit form.
type AuditSubcategory struct {
	Key   string `json:"id"`
	Label string `json:"label"`
	id    string
}

// AuditSubcategories are those the form offers, named as Windows does in
// English and addressed by GUID.
var AuditSubcategories = []AuditSubcategory{
	{"credential_validation", "Credential Validation", "0CCE923F"},
	{"user_account_management", "User Account Management", "0CCE9235"},
	{"security_group_management", "Security Group Management", "0CCE9237"},
	{"computer_account_management", "Computer Account Management", "0CCE9236"},
	{"logon", "Logon", "0CCE9215"},
	{"logoff", "Logoff", "0CCE9216"},
	{"account_lockout", "Account Lockout", "0CCE9217"},
	{"special_logon", "Special Logon", "0CCE921B"},
	{"other_logon_logoff", "Other Logon/Logoff Events", "0CCE921C"},
	{"process_creation", "Process Creation", "0CCE922B"},
	{"plug_and_play", "Plug and Play Events", "0CCE9248"},
	{"file_share", "File Share", "0CCE9224"},
	{"removable_storage", "Removable Storage", "0CCE9245"},
	{"other_object_access", "Other Object Access Events", "0CCE9227"},
	{"audit_policy_change", "Audit Policy Change", "0CCE922F"},
	{"authentication_policy_change", "Authentication Policy Change", "0CCE9230"},
	{"sensitive_privilege_use", "Sensitive Privilege Use", "0CCE9228"},
	{"security_state_change", "Security State Change", "0CCE9210"},
	{"security_system_extension", "Security System Extension", "0CCE9211"},
	{"system_integrity", "System Integrity", "0CCE9212"},
}

const auditGUIDTail = "-69AE-11D9-BED3-505054503030"

// lockedForever stands for a lockout only an administrator ends, which
// Windows stores as -1 and which is the strictest value, not the weakest.
const lockedForever = 99999

const notOnDC = "if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) { 'unknown: this is a domain controller; set this in the domain''s Group Policy' } else { "

// accountRule reads one key of the exported security policy.
func accountRule(key, op string, value int) string {
	return "u:" + notOnDC + "$f = Join-Path $env:TEMP ('mustra-' + [guid]::NewGuid() + '.inf'); try { secedit.exe /export /cfg $f /areas SECURITYPOLICY /quiet | Out-Null; " +
		"$t = @(Get-Content -LiteralPath $f -ErrorAction SilentlyContinue); if (-not ($t -like '*System Access*')) { 'unknown: Windows did not export its account policy' } else { " +
		"$m = $t | Select-String -Pattern '^\\s*" + key + "\\s*=\\s*(-?\\d+)' | Select-Object -First 1; " +
		"if ($m) { 'value ' + $m.Matches[0].Groups[1].Value" + map[bool]string{true: ".Replace('-1', '" + strconv.Itoa(lockedForever) + "')"}[key == "LockoutDuration"] + " } else { 'not set' } } } " +
		"finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue } }" +
		fmt.Sprintf(" -> n:value (-?\\d+) compare %s %d", op, value)
}

// accountFix writes keys through a template of its own, which leaves every
// key it does not name as it is.
func accountFix(lines ...string) string {
	inf := []string{"'[Unicode]'", "'Unicode=yes'", "'[Version]'", `'signature="$CHICAGO$"'`, "'Revision=1'", "'[System Access]'"}
	for _, l := range lines {
		inf = append(inf, psq(l))
	}
	return "if ((Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4) { throw 'this is a domain controller' }; " +
		"$b = Join-Path $env:TEMP ('mustra-' + [guid]::NewGuid()); try { @(" + strings.Join(inf, ", ") + ") | Set-Content -LiteralPath ($b + '.inf') -Encoding Unicode; " +
		"secedit.exe /configure /db ($b + '.sdb') /cfg ($b + '.inf') /areas SECURITYPOLICY /quiet | Out-Null; " +
		// 3 is success with warnings.
		"if (@(0, 3) -notcontains $LASTEXITCODE) { throw ('secedit ended with code ' + $LASTEXITCODE) } } " +
		"finally { Remove-Item -Path ($b + '.*') -Force -ErrorAction SilentlyContinue }"
}

func compileWindowsAccounts(c WindowsAccountsConfig) ([]proto.EnforceSetting, error) {
	var out []proto.EnforceSetting
	add := func(id, severity, name, fix string, rules ...string) {
		out = append(out, proto.EnforceSetting{ID: stableID(KindWindowsAccounts, id), Severity: severity, Name: name, Rules: rules, RemediateWindows: fix})
	}
	within := func(what string, v *int, lo, hi int) error {
		if v != nil && (*v < lo || *v > hi) {
			return fmt.Errorf("%s is %d to %d", what, lo, hi)
		}
		return nil
	}
	for _, err := range []error{
		within("the minimum password length", c.MinLength, 1, 14),
		within("the number of remembered passwords", c.History, 1, 24),
		within("the maximum password age", c.MaxAgeDays, 0, 999),
		within("the minimum password age", c.MinAgeDays, 1, 998),
		within("the number of wrong passwords before a lockout", c.LockoutThreshold, 1, 999),
	} {
		if err != nil {
			return nil, err
		}
	}
	if c.MinAgeDays != nil && c.MaxAgeDays != nil && *c.MaxAgeDays > 0 && *c.MinAgeDays >= *c.MaxAgeDays {
		return nil, fmt.Errorf("the minimum password age has to be shorter than the maximum")
	}
	if v := c.MinLength; v != nil {
		add("min_length", "high", fmt.Sprintf("Passwords have at least %d characters", *v),
			accountFix(fmt.Sprintf("MinimumPasswordLength = %d", *v)), accountRule("MinimumPasswordLength", ">=", *v))
	}
	if c.Complexity {
		add("complexity", "high", "Passwords must be complex", accountFix("PasswordComplexity = 1"), accountRule("PasswordComplexity", "==", 1))
	}
	if v := c.History; v != nil {
		add("history", "medium", fmt.Sprintf("The last %d passwords cannot be used again", *v),
			accountFix(fmt.Sprintf("PasswordHistorySize = %d", *v)), accountRule("PasswordHistorySize", ">=", *v))
	}
	if v := c.MaxAgeDays; v != nil && *v == 0 {
		add("max_age", "low", "Passwords never expire", accountFix("MaximumPasswordAge = -1"), accountRule("MaximumPasswordAge", "==", -1))
	} else if v != nil {
		add("max_age", "medium", fmt.Sprintf("Passwords expire after at most %d days", *v),
			accountFix(fmt.Sprintf("MaximumPasswordAge = %d", *v)), accountRule("MaximumPasswordAge", ">=", 1), accountRule("MaximumPasswordAge", "<=", *v))
	}
	if v := c.MinAgeDays; v != nil {
		add("min_age", "low", fmt.Sprintf("Passwords are kept for at least %d day(s)", *v),
			accountFix(fmt.Sprintf("MinimumPasswordAge = %d", *v)), accountRule("MinimumPasswordAge", ">=", *v))
	}
	if v := c.LockoutThreshold; v != nil {
		reset, minutes := c.LockoutResetMinutes, c.LockoutMinutes
		if reset < 1 || reset > 99999 || minutes < 0 || minutes > 99999 {
			return nil, fmt.Errorf("the lockout count resets after 1 to 99999 minutes, and a lockout lasts 0 (until an administrator ends it) to 99999")
		}
		if minutes > 0 && minutes < reset {
			return nil, fmt.Errorf("a lockout cannot end before the count of wrong passwords resets")
		}
		stored, checked, how := minutes, minutes, fmt.Sprintf("for %d minutes", minutes)
		if minutes == 0 {
			stored, checked, how = -1, lockedForever, "until an administrator unlocks them"
		}
		// Windows accepts these three only as a set that fits together.
		add("lockout", "high", fmt.Sprintf("Accounts lock after at most %d wrong passwords, %s", *v, how),
			accountFix(fmt.Sprintf("LockoutBadCount = %d", *v), fmt.Sprintf("ResetLockoutCount = %d", reset), fmt.Sprintf("LockoutDuration = %d", stored)),
			accountRule("LockoutBadCount", ">=", 1), accountRule("LockoutBadCount", "<=", *v),
			accountRule("ResetLockoutCount", ">=", reset), accountRule("LockoutDuration", ">=", checked))
	}
	for key := range c.Audit {
		if !slices.ContainsFunc(AuditSubcategories, func(a AuditSubcategory) bool { return a.Key == key }) {
			return nil, fmt.Errorf("unknown audit subcategory %q", key)
		}
	}
	for _, a := range AuditSubcategories {
		// 1 is success and 2 failure, in one number.
		var match, args, what string
		switch c.Audit[a.Key] {
		case "":
			continue
		case "success":
			match, args, what = "[13]", "/success:enable", "success is audited"
		case "failure":
			match, args, what = "[23]", "/failure:enable", "failure is audited"
		case "both":
			match, args, what = "3", "/success:enable /failure:enable", "success and failure are audited"
		case "none":
			match, args, what = "0", "/success:disable /failure:disable", "nothing is audited"
		default:
			return nil, fmt.Errorf("audit %s is success, failure, both or none", a.Label)
		}
		guid := "{" + a.id + auditGUIDTail + "}"
		add("audit:"+a.Key, "medium", "Audit "+a.Label+": "+what,
			"auditpol.exe /set '/subcategory:"+guid+"' "+args+" | Out-Null; if ($LASTEXITCODE -ne 0) { throw ('auditpol ended with code ' + $LASTEXITCODE) }",
			"u:$f = Join-Path $env:TEMP ('mustra-' + [guid]::NewGuid() + '.csv'); try { auditpol.exe /backup ('/file:' + $f) | Out-Null; "+
				"$l = Get-Content -LiteralPath $f -ErrorAction SilentlyContinue | Where-Object { $_ -like '*"+guid+"*' } | Select-Object -First 1; "+
				"if ($l) { 'value ' + ($l -split ',')[-1].Trim() } else { 'unknown: Windows did not export this audit setting' } } "+
				"finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue } -> r:^value "+match+"$")
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the policy sets nothing: fill in a password or lockout value, or choose what to audit")
	}
	return out, nil
}
