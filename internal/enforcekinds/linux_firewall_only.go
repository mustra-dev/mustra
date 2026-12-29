package enforcekinds

import (
	"strings"
)

// The Linux Firewall option to allow nothing the policy does not list. It is
// one more setting, whose check names every other allowance and whose fix
// adds what the policy lists first and then takes the others away.
//
// Left alone, because taking them away breaks more than it closes: DHCPv6's
// answers, which connection tracking does not know; rules that refuse
// something; and what is routed rather than received. On nftables there is
// nothing to do: a packet has to pass mustra's own table whatever other
// tables accept.

// fwdOnlyPrelude defines extras, which prints "option value" for each
// allowance of zone $z that the policy does not list; $f is fwp or fwr.
func (g lfwGen) fwdOnlyPrelude() string {
	services, ports, rich := "dhcpv6-client", "", "case \"$l\" in "
	for _, r := range g.rules {
		if r.ssh && r.lo == 22 {
			services += " ssh"
		}
		if r.source == "" {
			ports += " " + r.port("-") + "/" + r.proto
			continue
		}
		opt := fwdOption(r, "query")
		rich += opt[strings.Index(opt, "'"):] + ") ;; "
	}
	list := func(option, singular, keep string) string {
		return "for i in $($f --list-" + option + " 2>/dev/null); do case \" " + strings.TrimSpace(keep) + " \" in *\" $i \"*) ;; *) echo \"" + singular + " $i\";; esac; done; "
	}
	return "extras() { " + list("services", "service", services) + list("ports", "port", ports) +
		list("protocols", "protocol", "") + list("source-ports", "source-port", "") + list("forward-ports", "forward-port", "") +
		"$f --list-rich-rules 2>/dev/null | while IFS= read -r l; do " + rich + "*' accept'|*' accept '*) printf 'rich-rule %s\\n' \"$l\";; esac; done; }; " +
		"fs=fwp; [ \"$r\" = 0 ] || fs='fwp fwr'; "
}

// ufwExtras prints the tuple of every inbound allowance the policy does not
// list, without its comment.
func (g lfwGen) ufwExtras() string {
	keep := ""
	for _, r := range g.rules {
		sources := []string{r.source}
		if r.source == "" {
			sources = []string{"0.0.0.0/0", "::/0"}
		}
		for _, src := range sources {
			// The whole tuple: a rule for one interface has more after "in".
			keep += " -e '" + strings.TrimSuffix(ufwTuple(r, src), "( |$)") + "( comment=|$)'"
		}
	}
	s := "cat /etc/ufw/user.rules /etc/ufw/user6.rules 2>/dev/null | grep -E '^### tuple ### (allow|limit)(_log|_log-all)? .* in(_[^ ]+)?( comment=[0-9a-f]*)?$'"
	if keep != "" {
		s += " | grep -Ev" + keep
	}
	return s + " | sed -e 's/^### tuple ### //' -e 's/ comment=[0-9a-f]*$//'"
}

// ufwDelete takes one tuple away: action proto dport destination sport
// source, the two application names if it has any, and the direction with its
// interface.
const ufwDelete = "while read -r a p dp d sp s x y w; do " +
	"[ -n \"$y\" ] || { w=$x; x=-; y=-; }; set --; " +
	"case \"$w\" in in_*) set -- on \"${w#in_}\";; esac; " +
	"case \"$a\" in *_log-all) set -- \"$@\" log-all;; *_log) set -- \"$@\" log;; esac; " +
	"[ \"$p\" = any ] || [ \"$x$y\" != -- ] || set -- \"$@\" proto \"$p\"; " +
	"set -- \"$@\" from \"$s\"; " +
	"if [ \"$y\" != - ]; then set -- \"$@\" app \"$(printf %s \"$y\" | sed 's/%20/ /g')\"; elif [ \"$sp\" != any ]; then set -- \"$@\" port \"$sp\"; fi; " +
	"set -- \"$@\" to \"$d\"; " +
	"if [ \"$x\" != - ]; then set -- \"$@\" app \"$(printf %s \"$x\" | sed 's/%20/ /g')\"; elif [ \"$dp\" != any ]; then set -- \"$@\" port \"$dp\"; fi; " +
	"ufw delete \"${a%%_*}\" in \"$@\" >/dev/null </dev/null || exit 1; done"

func (g lfwGen) onlyCheck() map[string]string {
	return map[string]string{
		"firewalld": g.fwdCheckPreludeOnly() + "for z in $zs; do for f in $fs; do $f --list-services >/dev/null 2>&1 || { echo \"unknown: could not read firewalld zone $z\"; exit 0; }; " +
			"o=$(extras | tr '\\n' ',' | sed -e 's/,$//' -e 's/,/, /g'); [ -z \"$o\" ] || { echo \"drift: firewalld zone $z also allows $o\"; exit 0; }; done; done; echo ok",
		"ufw": ufwCheckPrelude + "o=$(" + g.ufwExtras() + " | sed -E -e 's#^[^ ]+ ([^ ]+) [^ ]+ [^ ]+ [^ ]+ ([^ ]+) ([^ ]*[^- ][^ ]*) [^ ]+ in.*#\\3/\\1 from \\2#;t' -e 's#^[^ ]+ ([^ ]+) ([^ ]+) [^ ]+ [^ ]+ ([^ ]+) .*#\\2/\\1 from \\3#' | tr '\\n' ',' | sed -e 's/,$//' -e 's/,/, /g'); " +
			"[ -z \"$o\" ] && echo ok || echo \"drift: ufw also allows $o\"",
		"nftables": nftCheckPrelude + "echo ok",
	}
}

func (g lfwGen) fwdCheckPreludeOnly() string {
	return fwdCheckPrelude + g.fwdZones() + g.fwdOnlyPrelude()
}

func (g lfwGen) onlyFix() map[string]string {
	fwd, ufw := "", ""
	for _, r := range g.rules {
		fwd += fwdAdd(r) + " && "
		ufw += ufwAdd(r) + " && "
	}
	return map[string]string{
		"firewalld": fwdFixPrelude + g.fwdZones() + g.fwdOnlyPrelude() + "for z in $zs; do { " + fwd + "true; } || exit 1; " +
			"for f in $fs; do extras | while read -r k v; do $f --remove-\"$k\"=\"$v\" >/dev/null </dev/null || exit 1; done || exit 1; done; done",
		"ufw":      ufw + "{ " + g.ufwExtras() + " | " + ufwDelete + "; }",
		"nftables": g.nftApply(),
	}
}
