//go:build linux || freebsd

package agent

import (
	"os"
	"path/filepath"
	"strings"
)

// sudoGrant is somebody sudoers lets run something.
type sudoGrant struct{ name, kind, via string }

// sudoersGrants reads who the sudoers file at base, and the directory beside
// it, grant something to. Aliases are replaced by their members.
func sudoersGrants(base string) []sudoGrant {
	files := []string{base}
	extra, _ := filepath.Glob(base + ".d/*")
	for _, path := range extra {
		// sudo leaves these out: backups and what packages put aside.
		if name := filepath.Base(path); !strings.Contains(name, ".") && !strings.HasSuffix(name, "~") {
			files = append(files, path)
		}
	}
	type rule struct {
		users      []string
		via        string
		noPassword bool
	}
	var rules []rule
	rootPassword := false
	aliases := map[string][]string{} // a file can use one another defines
	for _, path := range files {
		text, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		via := "sudoers"
		if path != base {
			via = "sudoers.d/" + filepath.Base(path)
		}
		for _, line := range strings.Split(strings.ReplaceAll(string(text), "\\\n", " "), "\n") {
			line = strings.TrimSpace(line)
			word, rest, _ := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
			switch {
			case word == "Defaults":
				rootPassword = sudoersRootPassword(rest, rootPassword)
			case line == "" || line[0] == '#' || line[0] == '@' || strings.HasPrefix(line, "Defaults") || !strings.Contains(line, "="):
			case word == "User_Alias":
				for rest != "" {
					var name string
					name, rest, _ = strings.Cut(rest, "=")
					aliases[strings.TrimSpace(name)], rest = sudoersList(rest)
					rest = strings.TrimPrefix(rest, ":")
				}
			case strings.HasSuffix(word, "_Alias"):
			default:
				users, _ := sudoersList(line)
				rules = append(rules, rule{users, via, strings.Contains(line, "NOPASSWD:")})
			}
		}
	}
	var out []sudoGrant
	var add func(user, via string, open map[string]bool)
	add = func(user, via string, open map[string]bool) {
		if members, ok := aliases[user]; ok {
			if !open[user] { // one can name itself
				open[user] = true
				for _, m := range members {
					add(m, via, open)
				}
			}
			return
		}
		kind := "user"
		if group, ok := strings.CutPrefix(user, "%"); ok {
			user, kind = strings.TrimPrefix(group, ":"), "group"
		}
		// Negated entries grant nothing; netgroups and numeric IDs are not
		// something this resolves.
		if user != "" && !strings.ContainsAny(user[:1], "!+#") {
			out = append(out, sudoGrant{user, kind, via})
		}
	}
	for _, r := range rules {
		for _, u := range r.users {
			// SUSE's own file lets ALL run everything, for the password of
			// root. That makes nobody an administrator who was not one.
			if u == "ALL" && rootPassword && !r.noPassword {
				continue
			}
			add(u, r.via, map[string]bool{})
		}
	}
	return out
}

// sudoersRootPassword reads the options of a Defaults line for everybody:
// whether sudo asks for the password of root (or of the account the command
// runs as) and not for the caller's own. was is what the lines before it said.
func sudoersRootPassword(options string, was bool) bool {
	options, _, _ = strings.Cut(options, "#")
	for _, o := range strings.Split(options, ",") {
		switch strings.Join(strings.Fields(o), "") {
		case "targetpw", "rootpw":
			was = true
		case "!targetpw", "!rootpw":
			was = false
		}
	}
	return was
}

// sudoersList reads the comma-separated list s starts with, and returns what
// follows it. A name can be quoted, or have a backslash before a space or
// another special character, as names from a Windows domain do.
func sudoersList(s string) (items []string, rest string) {
	for {
		s = strings.TrimLeft(s, " \t")
		var item strings.Builder
		quoted := false
		i := 0
		for ; i < len(s); i++ {
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				i++
				item.WriteByte(s[i])
				continue
			}
			if c == '"' {
				quoted = !quoted
				continue
			}
			if !quoted && (c == ' ' || c == '\t' || c == ',' || c == ':' && item.String() != "%") {
				break
			}
			item.WriteByte(c)
		}
		if item.Len() > 0 {
			items = append(items, item.String())
		}
		s = strings.TrimLeft(s[i:], " \t")
		if !strings.HasPrefix(s, ",") {
			return items, s
		}
		s = s[1:]
	}
}
