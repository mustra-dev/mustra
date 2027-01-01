package agent

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// The directory sensor: how this endpoint belongs to a directory and who
// is signed in, with what the directory knows about them (groups, whether
// the account is enabled or locked, password age, last logon). Windows
// asks Active Directory as the computer account, which every domain member
// may do, so no credentials are configured; Entra ID membership comes from
// dsregcmd. Linux reads realmd/SSSD, macOS dsconfigad and dscl.

func collectDirectory(ctx context.Context) ([]proto.DirectoryInfo, error) {
	var d proto.DirectoryInfo
	var err error
	switch runtime.GOOS {
	case "windows":
		d, err = directoryWindows(ctx)
	case "darwin":
		d = directoryDarwin(ctx)
	default:
		d = directoryLinux(ctx)
	}
	if err != nil {
		return nil, err
	}
	if d.Users == nil {
		d.Users = []proto.DirectoryUser{}
	}
	return []proto.DirectoryInfo{d}, nil
}

// signedInNames lists who is signed in, without duplicates.
func signedInNames(ctx context.Context) []string {
	seen := map[string]bool{}
	var out []string
	users, _ := collectLoggedInUsers(ctx)
	for _, u := range users {
		n := u.User
		if i := strings.LastIndexAny(n, `\`); i >= 0 {
			n = n[i+1:]
		}
		if n != "" && !seen[strings.ToLower(n)] {
			seen[strings.ToLower(n)] = true
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

const directoryScript = psUTF8Output + `
$ErrorActionPreference = 'SilentlyContinue'
$cs = Get-CimInstance Win32_ComputerSystem
$o = [ordered]@{ joined = [bool]$cs.PartOfDomain; kind = 'workgroup'; users = @() }
if ($cs.PartOfDomain) { $o.domain = $cs.Domain }
$o.dsregcmd = (dsregcmd /status 2>$null) -join "` + "`" + `n"
function Find($filter, $props) { $s = [adsisearcher]$filter; $s.PageSize = 1; foreach ($p in $props) { [void]$s.PropertiesToLoad.Add($p) }; $s.FindOne() }
function FileTimeIso($v) { if ($v) { $n = [int64]"$v"; if ($n -gt 0 -and $n -lt 9000000000000000000) { [DateTime]::FromFileTimeUtc($n).ToString('o') } } }
function V($p, $k) { if ($p[$k].Count) { [string]$p[$k][0] } }
if ($cs.PartOfDomain) {
  try { $o.site = [System.DirectoryServices.ActiveDirectory.ActiveDirectorySite]::GetComputerSite().Name } catch {}
  $o.nltest = (nltest /dsgetdc:$($cs.Domain) 2>$null) -join "` + "`" + `n"
  $c = Find "(&(objectCategory=computer)(sAMAccountName=$($env:COMPUTERNAME)` + "`" + `$))" @('distinguishedName','pwdLastSet','memberOf')
  if ($c) { $o.computer_dn = V $c.Properties 'distinguishedname'; $o.computer_ou = ($o.computer_dn -split ',', 2)[1]; $o.machine_password_last_set = FileTimeIso (V $c.Properties 'pwdlastset')
    $o.computer_groups = @($c.Properties['memberof'] | ForEach-Object { [string]$_ }) }
}
foreach ($n in ($env:MUSTRA_DIR_USERS -split ',' | Where-Object { $_ })) {
  $u = [ordered]@{ name = $n }
  $r = $null
  if ($cs.PartOfDomain) {
    $safe = $n -replace '[()*\\]', ''
    $r = Find "(&(objectCategory=person)(sAMAccountName=$safe))" @('userPrincipalName','displayName','mail','title','department','manager','distinguishedName','memberOf','userAccountControl','lockoutTime','msDS-User-Account-Control-Computed','pwdLastSet','lastLogonTimestamp','objectSid')
  }
  if ($r) {
    $p = $r.Properties
    $u.source = 'ad'; $u.upn = V $p 'userprincipalname'; $u.display_name = V $p 'displayname'; $u.email = V $p 'mail'
    $u.title = V $p 'title'; $u.department = V $p 'department'; $u.dn = V $p 'distinguishedname'
    $u.manager = V $p 'manager'
    $u.groups = @($p['memberof'] | ForEach-Object { [string]$_ })
    $uac = [int](V $p 'useraccountcontrol')
    $u.enabled = -not ($uac -band 2); $u.password_never_expires = [bool]($uac -band 0x10000)
    $u.lockout_time = V $p 'lockouttime'; $u.uac_computed = V $p 'msds-user-account-control-computed'
    $u.password_last_set = FileTimeIso (V $p 'pwdlastset'); $u.last_logon = FileTimeIso (V $p 'lastlogontimestamp')
    try { $u.sid = (New-Object Security.Principal.SecurityIdentifier($p['objectsid'][0], 0)).Value } catch {}
  } else {
    $lu = Get-LocalUser -Name $n
    if ($lu) {
      $u.source = 'local'; $u.display_name = $lu.FullName; $u.enabled = [bool]$lu.Enabled; $u.sid = $lu.SID.Value
      if ($lu.PasswordLastSet) { $u.password_last_set = $lu.PasswordLastSet.ToUniversalTime().ToString('o') }
      if ($lu.LastLogon) { $u.last_logon = $lu.LastLogon.ToUniversalTime().ToString('o') }
      $u.password_never_expires = -not $lu.PasswordExpires
      $u.groups = @(Get-LocalGroup | Where-Object { (Get-LocalGroupMember -Group $_ | Where-Object { $_.SID -eq $lu.SID }) } | ForEach-Object Name | Sort-Object)
    }
  }
  $o.users += [pscustomobject]$u
}
ConvertTo-Json -Depth 5 -Compress -InputObject ([pscustomobject]$o)
`

func directoryWindows(ctx context.Context) (proto.DirectoryInfo, error) {
	var d proto.DirectoryInfo
	cctx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", directoryScript)
	cmd.Env = append(cmd.Environ(), "MUSTRA_DIR_USERS="+strings.Join(signedInNames(ctx), ","))
	out, err := cmd.Output()
	if err != nil {
		return d, err
	}
	return parseDirectoryWindows(out)
}

var (
	// Anchored to the line: a value can be blank, and a device that is only
	// registered has WorkplaceTenantName and the like, about its user's
	// account and not about the machine.
	dsregField = regexp.MustCompile(`(?m)^[ \t]*(AzureAdJoined|TenantName|DeviceId)[ \t]*:[ \t]*(\S.*?)[ \t\r]*$`)
	// nltest translates its labels, and names the controller first.
	nltestDC = regexp.MustCompile(`\\\\(\S+)`)
)

// parseDirectoryWindows reads what directoryScript prints. What needs more
// than a field of an object is decided here, where it can be tested.
func parseDirectoryWindows(out []byte) (proto.DirectoryInfo, error) {
	var d proto.DirectoryInfo
	var raw struct {
		DSReg  string `json:"dsregcmd"`
		NLTest string `json:"nltest"`
		Users  []struct {
			LockoutTime string `json:"lockout_time"`
			UACComputed string `json:"uac_computed"`
		} `json:"users"`
	}
	if err := json.Unmarshal(out, &d); err != nil {
		return d, err
	}
	if err := json.Unmarshal(out, &raw); err != nil {
		return d, err
	}
	entra := false
	for _, m := range dsregField.FindAllStringSubmatch(raw.DSReg, -1) {
		switch m[1] {
		case "AzureAdJoined":
			entra = m[2] == "YES"
		case "TenantName":
			d.EntraTenant = m[2]
		case "DeviceId":
			d.EntraDeviceID = m[2]
		}
	}
	switch {
	case d.Joined && entra:
		d.Kind = "hybrid"
	case d.Joined:
		d.Kind = "ad"
	case entra:
		d.Kind = "entra"
	}
	if m := nltestDC.FindStringSubmatch(raw.NLTest); m != nil {
		d.DC = m[1]
	}
	namesOfDNs(d.ComputerGroups)
	for i := range d.Users {
		u := &d.Users[i]
		if u.Source != "ad" {
			continue
		}
		u.Manager = nameOfDN(u.Manager)
		namesOfDNs(u.Groups)
		u.Locked = accountLocked(raw.Users[i].UACComputed, raw.Users[i].LockoutTime)
	}
	return d, nil
}

// accountLocked tells whether an account is locked out now. lockoutTime stays
// set after the lockout has expired, until the next successful sign-in, so
// it only decides when the directory does not compute the flag.
func accountLocked(uacComputed, lockoutTime string) bool {
	const lockedOut = 0x10 // UF_LOCKOUT
	if flags, err := strconv.ParseInt(uacComputed, 10, 64); err == nil {
		return flags&lockedOut != 0
	}
	since, err := strconv.ParseInt(lockoutTime, 10, 64)
	return err == nil && since > 0
}

func namesOfDNs(dns []string) {
	for i, dn := range dns {
		dns[i] = nameOfDN(dn)
	}
	sort.Slice(dns, func(i, j int) bool { return strings.ToLower(dns[i]) < strings.ToLower(dns[j]) })
}

// nameOfDN is the name an object has in its own container: "Doe, John" for
// CN=Doe\, John,OU=Sales,DC=corp,DC=example. RFC 4514 escapes a character
// with a backslash, or writes a byte as a backslash and two hex digits.
func nameOfDN(dn string) string {
	if len(dn) > 3 && strings.EqualFold(dn[:3], "CN=") {
		dn = dn[3:]
	}
	var name []byte
	for i := 0; i < len(dn); i++ {
		switch {
		case dn[i] == ',':
			return string(name)
		case dn[i] == '\\' && i+1 < len(dn):
			if b, err := hex.DecodeString(dn[i+1 : min(i+3, len(dn))]); err == nil && len(b) == 1 {
				name = append(name, b[0])
				i += 2
				continue
			}
			i++
			name = append(name, dn[i])
		default:
			name = append(name, dn[i])
		}
	}
	return string(name)
}

var realmField = regexp.MustCompile(`^\s+([a-z-]+): (.*)$`)

func directoryLinux(ctx context.Context) proto.DirectoryInfo {
	d := proto.DirectoryInfo{Kind: "workgroup"}
	if out, err := exec.CommandContext(ctx, "realm", "list").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.HasPrefix(line, " ") && strings.TrimSpace(line) != "" && d.Domain == "" {
				d.Domain = strings.TrimSpace(line)
			}
			if m := realmField.FindStringSubmatch(line); m != nil && m[1] == "configured" && m[2] != "no" {
				d.Joined, d.Kind = true, "ad"
			}
		}
	}
	for _, n := range signedInNames(ctx) {
		u := proto.DirectoryUser{Name: n, Source: "local"}
		if strings.Contains(n, "@") || (d.Domain != "" && strings.HasSuffix(strings.ToLower(n), "@"+strings.ToLower(d.Domain))) {
			u.Source = "ad"
		}
		u.Groups = groupsOf(ctx, n)
		if out, err := exec.CommandContext(ctx, "getent", "passwd", n).Output(); err == nil {
			if f := strings.Split(strings.TrimSpace(string(out)), ":"); len(f) > 4 {
				u.DisplayName = strings.Split(f[4], ",")[0]
			}
		}
		d.Users = append(d.Users, u)
	}
	if !d.Joined {
		d.Domain = ""
	}
	return d
}

// macPerson is the owner of a Mac's display, or empty when that is not a
// person: nobody is signed in, or Setup Assistant runs.
func macPerson(name string) string {
	switch name {
	case "root", macSetupUser, "loginwindow":
		return ""
	}
	return name
}

// macSetupUser is who Setup Assistant runs as.
const macSetupUser = "_mbsetupuser"

func directoryDarwin(ctx context.Context) proto.DirectoryInfo {
	d := proto.DirectoryInfo{Kind: "workgroup"}
	if out, err := exec.CommandContext(ctx, "dsconfigad", "-show").Output(); err == nil {
		for _, line := range strings.Split(string(out), "\n") {
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			switch strings.TrimSpace(k) {
			case "Active Directory Domain":
				d.Domain, d.Joined, d.Kind = strings.TrimSpace(v), true, "ad"
			case "Computer Account":
				d.ComputerDN = strings.TrimSpace(v)
			}
		}
	}
	names := slices.DeleteFunc(signedInNames(ctx), func(n string) bool { return n == macSetupUser })
	if out, err := exec.CommandContext(ctx, "stat", "-f%Su", "/dev/console").Output(); err == nil {
		if c := macPerson(strings.TrimSpace(string(out))); c != "" && !containsFold(names, c) {
			names = append(names, c)
		}
	}
	for _, n := range names {
		u := proto.DirectoryUser{Name: n, Source: "local"}
		u.Groups = groupsOf(ctx, n)
		if out, err := exec.CommandContext(ctx, "dscl", ".", "-read", "/Users/"+n, "RealName").Output(); err == nil {
			lines := strings.Split(strings.TrimSpace(string(out)), "\n")
			u.DisplayName = strings.TrimSpace(lines[len(lines)-1])
			if strings.HasPrefix(u.DisplayName, "RealName:") {
				u.DisplayName = strings.TrimSpace(strings.TrimPrefix(u.DisplayName, "RealName:"))
			}
		}
		if d.Joined {
			if out, err := exec.CommandContext(ctx, "dscl", ".", "-read", "/Users/"+n, "OriginalNodeName").Output(); err == nil && strings.Contains(string(out), "Active Directory") {
				u.Source = "ad"
			}
		}
		d.Users = append(d.Users, u)
	}
	return d
}

// groupsOf lists a user's groups. Those of Active Directory have spaces in
// their names ("domain users"), which id -Gn prints like the spaces between
// groups. Only GNU's id can end each name with NUL; elsewhere the names come
// from plain id, which puts each one in brackets.
func groupsOf(ctx context.Context, user string) []string {
	var groups []string
	if out, err := exec.CommandContext(ctx, "id", "-Gnz", user).Output(); err == nil {
		for _, g := range strings.Split(string(out), "\x00") {
			if g = strings.TrimSpace(g); g != "" {
				groups = append(groups, g)
			}
		}
	} else if out, err := exec.CommandContext(ctx, "id", user).Output(); err == nil {
		groups = parseIDGroups(string(out))
	}
	sort.Strings(groups)
	return groups
}

var idNextGroup = regexp.MustCompile(`\),\d+(\(|,|$)`)

// parseIDGroups reads the groups from id's line:
//
//	uid=501(ana) gid=20(staff) groups=20(staff),513(CORP\domain users),12(everyone)
//
// A name may itself hold a comma or a bracket, so a group ends where the
// next number starts. A group without a name is only a number.
func parseIDGroups(out string) []string {
	_, list, ok := strings.Cut(strings.TrimSpace(out), " groups=")
	if !ok {
		return nil
	}
	var groups []string
	for list != "" {
		n := len(list) - len(strings.TrimLeft(list, "0123456789"))
		if n == 0 {
			break
		}
		name, rest := list[:n], list[n:]
		if strings.HasPrefix(rest, "(") {
			rest = rest[1:]
			if at := idNextGroup.FindStringIndex(rest); at != nil {
				name, rest = rest[:at[0]], rest[at[0]+1:]
			} else {
				name, rest = strings.TrimSuffix(rest, ")"), ""
			}
		}
		if name = strings.TrimSpace(name); name != "" {
			groups = append(groups, name)
		}
		list = strings.TrimPrefix(rest, ",")
	}
	return groups
}

func containsFold(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}
