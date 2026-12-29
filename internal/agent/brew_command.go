package agent

import "regexp"

// brewCall matches brew where a shell command begins: at the start, after an
// operator, or after a keyword that takes a command. Group 1 is what comes
// before it, 2 the blanks, 3 what may lead a command (variables, and the
// wrappers env, nice, time, arch and caffeinate with their options), 4 the
// path brew was given by.
var brewCall = regexp.MustCompile(`(^|[;&|(\n]|(?:^|[\s;&|(])(?:if|then|elif|else|while|until|do|!|\{)\s)` +
	`([ \t]*)` +
	`((?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:[^\s;&|()'"]|'[^']*'|"[^"]*")*|(?:/usr/bin/)?(?:env|nice|time|arch|caffeinate)|-[A-Za-z0-9_]+|[0-9]+)[ \t]+)*)` +
	`((?:/[A-Za-z0-9._/-]*/)?)brew([ \t])`)

// brewAsOwner makes every brew of a shell command run as the account the
// Homebrew prefix belongs to, since brew refuses to run as root. The rest of
// the command keeps the agent's rights. A brew named without its path gets
// path, because a service's PATH does not have it.
//
// -H so HOME is the target account's: brew keys its prefix detection, caches
// and taps off it.
func brewAsOwner(command, owner, path string) string {
	return brewCall.ReplaceAllStringFunc(command, func(m string) string {
		g := brewCall.FindStringSubmatch(m)
		if g == nil {
			return m
		}
		brew := path
		if g[4] != "" {
			brew = g[4] + "brew"
		}
		return g[1] + g[2] + "sudo -u " + owner + " -H " + g[3] + brew + g[5]
	})
}
