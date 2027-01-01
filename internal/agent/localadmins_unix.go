//go:build linux || freebsd

package agent

import (
	"bufio"
	"context"
	"os"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Who can administer a Linux endpoint, read from the files that decide it
// rather than by asking a command: uid 0 accounts in /etc/passwd, the
// members of the groups distributions use to grant sudo (sudo on Debian,
// wheel on Red Hat and Arch, admin on older Ubuntu), and explicit grants in
// /etc/sudoers and /etc/sudoers.d. This is what a local attacker with a
// foothold would read too, and it does not require sudo itself to run —
// except that sudoers is root-readable only, which the agent is.
//
// Of sudoers only who is granted something is read (sudoers.go). The command
// list is not interpreted, because "can run one command as root" is still a lead
// worth showing and the alternative was silently dropping grants the
// reader did not understand.
func collectLocalAdmins(ctx context.Context) ([]proto.LocalAdmin, error) {
	var rows []proto.LocalAdmin
	seen := map[string]bool{}
	add := func(name, kind, via string) {
		key := kind + ":" + name
		if name == "" || seen[key] {
			return
		}
		seen[key] = true
		rows = append(rows, proto.LocalAdmin{Name: name, Kind: kind, Source: "local", Via: via})
	}

	// uid 0: root, and anything else somebody gave uid 0 to.
	if f, err := os.Open("/etc/passwd"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			parts := strings.Split(sc.Text(), ":")
			if len(parts) >= 3 && parts[2] == "0" {
				add(parts[0], "user", "uid 0")
			}
		}
		f.Close()
	}

	// The sudo groups. Membership is listed on the group line; a user whose
	// primary group is one of these (rare, but possible) is caught through
	// /etc/passwd's gid field.
	adminGroups := map[string]bool{"sudo": true, "wheel": true, "admin": true}
	gidOf := map[string]string{}
	if f, err := os.Open("/etc/group"); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			parts := strings.Split(sc.Text(), ":")
			if len(parts) < 4 || !adminGroups[parts[0]] {
				continue
			}
			gidOf[parts[2]] = parts[0]
			for _, m := range strings.Split(parts[3], ",") {
				if m = strings.TrimSpace(m); m != "" {
					add(m, "user", parts[0]+" group")
				}
			}
		}
		f.Close()
	}
	if len(gidOf) > 0 {
		if f, err := os.Open("/etc/passwd"); err == nil {
			sc := bufio.NewScanner(f)
			for sc.Scan() {
				parts := strings.Split(sc.Text(), ":")
				if len(parts) >= 4 {
					if g, ok := gidOf[parts[3]]; ok {
						add(parts[0], "user", g+" group")
					}
				}
			}
			f.Close()
		}
	}

	// FreeBSD's sudo is a package, so its files are under /usr/local. SUSE
	// keeps the file it ships in /usr/etc, where sudo reads it while there is
	// none in /etc.
	bases := []string{"/etc/sudoers", "/usr/local/etc/sudoers"}
	if _, err := os.Stat("/etc/sudoers"); os.IsNotExist(err) {
		bases = append(bases, "/usr/etc/sudoers")
	}
	for _, base := range bases {
		for _, g := range sudoersGrants(base) {
			add(g.name, g.kind, g.via)
		}
	}
	if rows == nil {
		rows = []proto.LocalAdmin{}
	}
	return rows, nil
}
