package agent

import "strings"

// keptSDDL cuts a Windows file's security descriptor down to what belongs to
// the file: its owner, its group and the entries of its access list that were
// set on it. Entries it only had from its folder are left out, as it gets
// the folder's of today when it is put back, unless the file was closed to
// them (P), when it has none. ok is false for a text that is none, or that
// has no access list at all, which would let everybody in.
func keptSDDL(sddl string) (kept string, ok bool) {
	at := strings.Index(sddl, "D:")
	if at < 0 || strings.Contains(sddl[:at], "(") {
		return "", false
	}
	list := sddl[at+2:]
	open := strings.IndexByte(list, '(')
	if open < 0 {
		open = len(list)
	}
	flags := list[:open]
	if strings.Contains(flags, "NO_ACCESS_CONTROL") {
		return "", false
	}
	var b strings.Builder
	b.WriteString(sddl[:at] + "D:")
	if strings.HasPrefix(flags, "P") {
		b.WriteString("P")
	}
	// An entry can hold brackets of its own, in a condition.
	for list = list[open:]; strings.HasPrefix(list, "("); {
		depth, end, quoted := 0, -1, false
		for i := 0; i < len(list) && end < 0; i++ {
			switch c := list[i]; {
			case c == '"':
				quoted = !quoted
			case quoted:
			case c == '(':
				depth++
			case c == ')':
				if depth--; depth == 0 {
					end = i + 1
				}
			}
		}
		if end < 0 {
			return "", false
		}
		if f := strings.SplitN(list[:end], ";", 3); len(f) < 3 {
			return "", false
		} else if !inheritedACE(f[1]) {
			b.WriteString(list[:end])
		}
		list = list[end:]
	}
	return b.String(), true
}

// inheritedACE looks for ID among an entry's flags, which are two letters each.
func inheritedACE(flags string) bool {
	for i := 0; i+2 <= len(flags); i += 2 {
		if flags[i:i+2] == "ID" {
			return true
		}
	}
	return false
}
