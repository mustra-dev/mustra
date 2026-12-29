//go:build !windows

package agent

import (
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// What is kept of a file's extended attributes: a file has a few small ones,
// and its owner decides how many.
const (
	maxRevealAttrs     = 64
	maxRevealAttrBytes = 1 << 20
)

// readRevealAttrs reads the extended attributes of an open file that
// keepRevealAttr wants back. left says that some were not kept.
func readRevealAttrs(fd int) (attrs map[string][]byte, left bool) {
	size, err := unix.Flistxattr(fd, nil)
	if err != nil || size <= 0 {
		return nil, err != nil && err != unix.ENOTSUP && err != unix.EPERM
	}
	names := make([]byte, min(size, 64<<10))
	n, err := unix.Flistxattr(fd, names)
	if err != nil {
		return nil, true
	}
	total := 0
	for _, name := range strings.Split(string(names[:n]), "\x00") {
		if name == "" || !keepRevealAttr(name) {
			continue
		}
		size, err := unix.Fgetxattr(fd, name, nil)
		if err != nil || !utf8.ValidString(name) || len(attrs) >= maxRevealAttrs || size > maxRevealAttrBytes-total {
			left = true
			continue
		}
		value := make([]byte, size)
		if size > 0 {
			if size, err = unix.Fgetxattr(fd, name, value); err != nil {
				left = true
				continue
			}
		}
		if attrs == nil {
			attrs = map[string][]byte{}
		}
		attrs[name] = value[:size]
		total += size
	}
	return attrs, left
}

// writeRevealAttrs puts them on an open file and reports whether all took.
func writeRevealAttrs(fd int, attrs map[string][]byte) bool {
	all := true
	for name, value := range attrs {
		if keepRevealAttr(name) && unix.Fsetxattr(fd, name, value, 0) != nil {
			all = false
		}
	}
	return all
}
