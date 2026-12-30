//go:build !windows

package agent

// oemText: only Windows has a code page for the console.
func oemText(b []byte) string { return string(b) }
