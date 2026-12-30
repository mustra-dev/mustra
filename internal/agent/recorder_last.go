package agent

import (
	"regexp"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// lastSession is a line of `last` up to when the session began. What follows
// changes: "still logged in" becomes "- 09:30  (01:12)" at the logout.
var lastSession = regexp.MustCompile(`^\S+\s.*?\s[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d\d:\d\d`)

// logonFromLast reads one line of macOS's `last`. session is the same for
// every line about one session.
func logonFromLast(line string) (session string, ev proto.RecorderEvent, ok bool) {
	f := strings.Fields(line)
	if len(f) < 4 || f[0] == "reboot" || f[0] == "shutdown" || f[0] == "wtmp" {
		return "", ev, false
	}
	if session = lastSession.FindString(line); session == "" {
		session = line
	}
	src := "console"
	if strings.Contains(f[2], ".") {
		src = f[2]
	}
	return session, proto.RecorderEvent{Kind: "logon", Op: "success", User: f[0], LogonType: f[1], Source: src,
		Summary: "logon " + f[0] + " on " + f[1] + " from " + src}, true
}
