package store

// ListLimit is how many rows a list answers with: what the caller asked for,
// or def without a number. One who asks for more than a list gives wants as
// many as there are, so that is most, and not def, which can be far fewer.
func ListLimit(asked, def, most int) int {
	if asked <= 0 {
		return def
	}
	return min(asked, most)
}
