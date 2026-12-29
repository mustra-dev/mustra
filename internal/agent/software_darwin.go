//go:build darwin

package agent

import "os"

// rewriteForPlatform redirects Homebrew through the account that owns the
// prefix. The agent is root — a LaunchDaemon, which is what gives it the
// rights to manage the machine — and Homebrew flatly refuses to run as
// root. Without this, the obvious `brew install x` in a package fails on
// every Mac with advice rather than an install, which would make Homebrew
// packages effectively unusable.
func rewriteForPlatform(command string) string {
	if !brewCall.MatchString(command) || os.Geteuid() != 0 {
		return command
	}
	path, err := lookBrew()
	if err != nil {
		return command
	}
	owner, err := brewPrefixOwner(path)
	if err != nil {
		return command // let it fail with brew's own message rather than ours
	}
	return brewAsOwner(command, owner, path)
}
