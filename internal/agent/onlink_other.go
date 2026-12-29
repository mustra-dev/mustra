//go:build !windows

package agent

// adapterOnLink6 is Windows' way of asking; the others read their routes.
func adapterOnLink6() []linkPrefix { return nil }
