package agent

import "strings"

// adminSource says where a member of Windows' Administrators is defined:
// builtin (S-1-5-32-*, the groups Windows ships with), local (this computer's
// own accounts), or domain (Active Directory or Entra ID).
// Get-LocalGroupMember's PrincipalSource made the same distinction. In a file
// for every system so that it is tested on all of them.
func adminSource(sid, domain, computer string) string {
	switch {
	case strings.HasPrefix(sid, "S-1-5-32-"):
		return "builtin"
	case strings.HasPrefix(sid, "S-1-12-1-"), strings.EqualFold(domain, "AzureAD"):
		return "domain"
	case strings.HasPrefix(sid, "S-1-5-") && !strings.HasPrefix(sid, "S-1-5-21-"), strings.EqualFold(domain, "NT AUTHORITY"):
		// SYSTEM, INTERACTIVE, a service. Windows translates the name before
		// them (NT-AUTORITÄT, AUTORITE NT), so the SID says it.
		return "unknown"
	case domain != "" && strings.EqualFold(domain, computer):
		return "local"
	case domain != "":
		return "domain"
	}
	return "unknown"
}
