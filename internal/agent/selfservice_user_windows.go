//go:build windows

package agent

// interactiveUser is the account signed in at the console, or over Remote
// Desktop (signedInSession). The agent runs as SYSTEM, so its own account is
// no use as a greeting.
func interactiveUser() string {
	s, token, err := signedInSession("")
	if err != nil {
		return ""
	}
	token.Close()
	return s.Name
}
