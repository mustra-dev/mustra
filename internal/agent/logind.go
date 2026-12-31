package agent

import (
	"context"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/host"

	"github.com/mustra-dev/mustra/internal/proto"
)

// maxLoginSessions bounds what one question to loginctl names.
const maxLoginSessions = 512

// loginSessions are the sessions of the people signed in to a Unix endpoint.
// They come from the login records (utmp), which a growing number of Linux
// distributions no longer write, because their time stamps end in 2038. Nobody
// seemed to be signed in there, and work that runs as the signed-in user waited
// for ever. systemd-logind is asked where the records name nobody.
func loginSessions(ctx context.Context) ([]proto.LoggedInUser, error) {
	users, err := host.UsersWithContext(ctx)
	if runtime.GOOS == "linux" && (err != nil || len(users) == 0) {
		if found, ok := logindSessions(ctx); ok {
			return found, nil
		}
	}
	if err != nil {
		return nil, err
	}
	out := make([]proto.LoggedInUser, 0, len(users))
	for _, u := range users {
		started := ""
		if u.Started > 0 {
			started = time.Unix(int64(u.Started), 0).UTC().Format(time.RFC3339)
		}
		out = append(out, proto.LoggedInUser{User: u.User, Terminal: u.Terminal, Host: u.Host, Started: started})
	}
	return out, nil
}

// logindSessions asks systemd-logind. It says false where there is none.
func logindSessions(ctx context.Context) ([]proto.LoggedInUser, bool) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	list, err := exec.CommandContext(ctx, "loginctl", "list-sessions", "--no-legend", "--no-pager").Output()
	if err != nil {
		return nil, false
	}
	args := []string{"show-session", "-p", "Name", "-p", "State", "-p", "Class", "-p", "TTY", "-p", "Display",
		"-p", "RemoteHost", "-p", "Timestamp", "--"}
	ids := loginctlIDs(string(list))
	if len(ids) == 0 {
		return []proto.LoggedInUser{}, true
	}
	cmd := exec.CommandContext(ctx, "loginctl", append(args, ids...)...)
	cmd.Env = append(cmd.Environ(), "LC_ALL=C", "TZ=UTC") // the time stamp is written for people
	// A session that ended since it was listed is an error, after the others.
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return nil, false
	}
	return parseLogindSessions(string(out)), true
}

func loginctlIDs(list string) []string {
	var ids []string
	for line := range strings.Lines(list) {
		if f := strings.Fields(line); len(f) > 0 && len(ids) < maxLoginSessions {
			ids = append(ids, f[0])
		}
	}
	return ids
}

// parseLogindSessions reads what loginctl show-session prints: Name=value
// lines, with an empty line between two sessions.
func parseLogindSessions(out string) []proto.LoggedInUser {
	found := []proto.LoggedInUser{}
	for block := range strings.SplitSeq(strings.ReplaceAll(out, "\r\n", "\n"), "\n\n") {
		p := map[string]string{}
		for line := range strings.Lines(block) {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
				p[k] = v
			}
		}
		// The login screen, cron jobs and the user's own service manager have
		// sessions too. One that is closing is left over from a sign-out.
		if p["Name"] == "" || p["State"] == "closing" ||
			!slices.Contains([]string{"user", "user-early", "user-light", "user-early-light"}, p["Class"]) {
			continue
		}
		u := proto.LoggedInUser{User: p["Name"], Terminal: p["TTY"], Host: p["RemoteHost"]}
		if p["Display"] != "" {
			u.Terminal = p["Display"]
		}
		if t, err := time.Parse("Mon 2006-01-02 15:04:05 MST", p["Timestamp"]); err == nil {
			u.Started = t.UTC().Format(time.RFC3339)
		}
		found = append(found, u)
	}
	return found
}
