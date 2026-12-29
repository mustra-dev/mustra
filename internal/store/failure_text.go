package store

import "strings"

// failureText is an error as a text column can take it, at most n bytes long.
// An error can quote what another system answered, in any encoding and cut
// anywhere, and Postgres refuses text that is not UTF-8 or holds a NUL. A
// failure that cannot be recorded is worse than one with a character missing:
// what failed goes on looking healthy.
func failureText(s string, n int) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}
