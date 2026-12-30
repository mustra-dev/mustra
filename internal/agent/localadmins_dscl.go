package agent

import "strings"

// dsclSearchName is the record that dscl's -search found: its name, then two
// tabs and the attribute that matched. "" when there is none, or several. In a
// file for every system so that it is tested on all of them.
func dsclSearchName(out string) string {
	found := ""
	for line := range strings.Lines(out) {
		name, _, ok := strings.Cut(line, "\t\tGeneratedUID = ")
		if !ok {
			continue
		}
		if name = strings.TrimSpace(name); found != "" && name != found {
			return ""
		}
		found = name
	}
	return found
}
