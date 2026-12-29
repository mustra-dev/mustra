// Package rpmver orders rpm package versions as rpm itself does
// (lib/rpmvercmp.c): advisories name the first version with the fix, and an
// installed one that sorts before it does not have it.
package rpmver

import (
	"cmp"
	"strings"
)

// Compare returns -1, 0 or 1 as a is older, equal or newer than b. Both are
// [epoch:]version[-release]; no epoch is epoch 0, and a side without a release
// is compared by its version alone.
func Compare(a, b string) int {
	ae, av, ar := Split(a)
	be, bv, br := Split(b)
	if c := compareNumbers(ae, be); c != 0 {
		return c
	}
	if c := segments(av, bv); c != 0 || ar == "" || br == "" {
		return c
	}
	return segments(ar, br)
}

// Split takes an [epoch:]version[-release] apart.
func Split(evr string) (epoch, version, release string) {
	evr = strings.TrimSpace(evr)
	if e, rest, ok := strings.Cut(evr, ":"); ok && strings.Trim(e, "0123456789") == "" {
		epoch, evr = strings.TrimLeft(e, "0"), rest
	}
	// Neither part has a dash of its own.
	if i := strings.LastIndexByte(evr, '-'); i >= 0 {
		return epoch, evr[:i], evr[i+1:]
	}
	return epoch, evr, ""
}

// compareNumbers orders digits of any length, without leading zeros.
func compareNumbers(a, b string) int {
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

func digit(c byte) bool { return c >= '0' && c <= '9' }
func alpha(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// segments compares runs of digits as numbers and runs of letters as text.
// Whatever stands between them only separates, except that '~' sorts before
// everything, the end included (1.0~rc1 < 1.0), and '^' after the end but
// before anything else (1.0 < 1.0^git1 < 1.0.1).
func segments(a, b string) int {
	for {
		a, b = strings.TrimLeftFunc(a, separator), strings.TrimLeftFunc(b, separator)
		at, bt := strings.HasPrefix(a, "~"), strings.HasPrefix(b, "~")
		if at || bt {
			if !at {
				return 1
			}
			if !bt {
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		ac, bc := strings.HasPrefix(a, "^"), strings.HasPrefix(b, "^")
		if ac || bc {
			switch {
			case a == "":
				return -1
			case b == "":
				return 1
			case !ac:
				return 1
			case !bc:
				return -1
			}
			a, b = a[1:], b[1:]
			continue
		}
		if a == "" || b == "" {
			return cmp.Compare(min(len(a), 1), min(len(b), 1))
		}
		kind := alpha
		if digit(a[0]) {
			kind = digit
		}
		x, y := run(a, kind), run(b, kind)
		if y == "" { // digits are newer than letters
			if digit(a[0]) {
				return 1
			}
			return -1
		}
		a, b = a[len(x):], b[len(y):]
		c := strings.Compare(x, y)
		if digit(x[0]) {
			c = compareNumbers(strings.TrimLeft(x, "0"), strings.TrimLeft(y, "0"))
		}
		if c != 0 {
			return c
		}
	}
}

func separator(r rune) bool {
	return r != '~' && r != '^' && (r > 127 || !digit(byte(r)) && !alpha(byte(r)))
}

func run(s string, kind func(byte) bool) string {
	i := 0
	for i < len(s) && kind(s[i]) {
		i++
	}
	return s[:i]
}
