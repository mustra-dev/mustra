package server

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// Version ranges for the fleet component search ("which endpoints have
// log4j-core below 2.17.1?"). Ecosystems version differently, so the
// comparison is the forgiving one every package manager's ordering agrees
// on for ordinary versions: split into runs of digits and of letters,
// compare digit runs as numbers and letter runs as text, and sort a
// pre-release tag (1.0.0-rc1, 2.0.0.beta) before the release it precedes.

// compareComponentVersions returns -1, 0 or 1.
func compareComponentVersions(a, b string) int {
	a, b = strings.TrimPrefix(strings.TrimSpace(a), "v"), strings.TrimPrefix(strings.TrimSpace(b), "v")
	// Build metadata (+incompatible, +build.5) never orders.
	if i := strings.IndexByte(a, '+'); i >= 0 {
		a = a[:i]
	}
	if i := strings.IndexByte(b, '+'); i >= 0 {
		b = b[:i]
	}
	ta, tb := versionTokens(a), versionTokens(b)
	for i := 0; i < len(ta) || i < len(tb); i++ {
		switch {
		case i >= len(ta):
			// a ran out: 1.0 < 1.0.1, but 1.0 > 1.0-rc1.
			if tb[i].alpha {
				return 1
			}
			return -1
		case i >= len(tb):
			if ta[i].alpha {
				return -1
			}
			return 1
		}
		x, y := ta[i], tb[i]
		if x.alpha != y.alpha {
			// A letter where the other has a number is a pre-release.
			if x.alpha {
				return -1
			}
			return 1
		}
		if !x.alpha {
			if c := compareDigits(x.s, y.s); c != 0 {
				return c
			}
			continue
		}
		if c := strings.Compare(strings.ToLower(x.s), strings.ToLower(y.s)); c != 0 {
			return c
		}
	}
	return 0
}

type versionToken struct {
	s     string
	alpha bool
}

func versionTokens(v string) []versionToken {
	var out []versionToken
	var cur []rune
	curAlpha := false
	flush := func() {
		if len(cur) > 0 {
			out = append(out, versionToken{s: string(cur), alpha: curAlpha})
			cur = cur[:0]
		}
	}
	for _, r := range v {
		switch {
		case unicode.IsDigit(r):
			if len(cur) > 0 && curAlpha {
				flush()
			}
			curAlpha = false
			cur = append(cur, r)
		case unicode.IsLetter(r):
			if len(cur) > 0 && !curAlpha {
				flush()
			}
			curAlpha = true
			cur = append(cur, r)
		default:
			flush()
		}
	}
	flush()
	return out
}

func compareDigits(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

// operatorSpace joins an operator to the version written after a space.
var operatorSpace = regexp.MustCompile(`([<>=!]=?)\s+`)

// versionConstraint is a conjunction of comparisons: ">=2.0 <2.17.1".
type versionConstraint []versionComparison

type versionComparison struct {
	op      string // "<", "<=", ">", ">=", "=", "!="
	version string
}

// parseVersionConstraint reads space- or comma-separated comparisons. A
// bare version means "exactly this one".
func parseVersionConstraint(s string) (versionConstraint, error) {
	s = operatorSpace.ReplaceAllString(s, "$1")
	var out versionConstraint
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		op := ""
		for _, candidate := range []string{"<=", ">=", "!=", "==", "<", ">", "="} {
			if strings.HasPrefix(part, candidate) {
				op = candidate
				break
			}
		}
		v := strings.TrimSpace(part[len(op):])
		if op == "" || op == "==" {
			op = "="
		}
		if v == "" {
			// "< 2.17.1" written with a space: the operator stands alone.
			return nil, fmt.Errorf("write the operator and version together, as in <2.17.1")
		}
		out = append(out, versionComparison{op: op, version: v})
	}
	return out, nil
}

func (c versionConstraint) matches(v string) bool {
	for _, cmp := range c {
		r := compareComponentVersions(v, cmp.version)
		ok := false
		switch cmp.op {
		case "<":
			ok = r < 0
		case "<=":
			ok = r <= 0
		case ">":
			ok = r > 0
		case ">=":
			ok = r >= 0
		case "=":
			ok = r == 0
		case "!=":
			ok = r != 0
		}
		if !ok {
			return false
		}
	}
	return true
}
