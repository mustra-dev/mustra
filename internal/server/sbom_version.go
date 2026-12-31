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

//
// 1.0 and 1.0.0 are one version, and not every word is a pre-release:
// 5.3.0.RELEASE and 32.0.0-jre are the release itself, and 1.1.1w and
// 1.0.post1 came after theirs.

// compareComponentVersions returns -1, 0 or 1.
func compareComponentVersions(a, b string) int {
	ta, tb := versionTokens(a), versionTokens(b)
	for i := 0; i < len(ta) || i < len(tb); i++ {
		switch {
		case i >= len(ta):
			return -tb[i].againstNothing()
		case i >= len(tb):
			return ta[i].againstNothing()
		}
		x, y := ta[i], tb[i]
		switch {
		case x.alpha != y.alpha:
			// 1.0-rc1 and 1.0.post1 both come before 1.0.1.
			if x.alpha {
				return -1
			}
			return 1
		case !x.alpha:
			if c := compareDigits(x.s, y.s); c != 0 {
				return c
			}
		case x.later != y.later:
			if y.later {
				return -1
			}
			return 1
		default:
			if c := strings.Compare(x.s, y.s); c != 0 {
				return c
			}
		}
	}
	return 0
}

// versionToken is a run of digits, or a word in lower case.
type versionToken struct {
	s     string
	alpha bool
	later bool // a word that marks something after the release
}

// againstNothing compares a version that goes on with t to one that ended.
func (t versionToken) againstNothing() int {
	if t.alpha && !t.later {
		return -1
	}
	return 1
}

var (
	// releaseWords say that this is the release, or what it was built for.
	releaseWords = map[string]bool{"final": true, "release": true, "ga": true, "stable": true, "jre": true, "android": true, "dfsg": true}
	laterWords   = map[string]bool{"post": true, "sp": true, "patch": true, "pl": true, "p": true, "u": true}
)

func versionTokens(v string) []versionToken {
	v = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(v)), "v")
	// Build metadata (+incompatible, +build.5) never orders.
	v, _, _ = strings.Cut(v, "+")
	var out []versionToken
	numbers := true // until the first word
	endNumbers := func() {
		for numbers && len(out) > 1 && strings.Trim(out[len(out)-1].s, "0") == "" {
			out = out[:len(out)-1]
		}
		numbers = false
	}
	runes := []rune(v)
	for i := 0; i < len(runes); {
		in := unicode.IsDigit
		if !in(runes[i]) {
			if in = unicode.IsLetter; !in(runes[i]) {
				i++
				continue
			}
		}
		end := i + 1
		for end < len(runes) && in(runes[end]) {
			end++
		}
		t := versionToken{s: string(runes[i:end]), alpha: unicode.IsLetter(runes[i])}
		if t.alpha {
			endNumbers()
			// 1.1.1w is a later 1.1.1, but 1.1.1b2 its second beta.
			t.later = laterWords[t.s] || end == i+1 && i > 0 && unicode.IsDigit(runes[i-1]) && (end == len(runes) || !unicode.IsDigit(runes[end]))
		}
		if !releaseWords[t.s] {
			out = append(out, t)
		}
		i = end
	}
	endNumbers()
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

// packageEpoch is what Debian and rpm put before some versions: 1:9.18.24-1.
var packageEpoch = regexp.MustCompile(`^[0-9]+:`)

func (c versionConstraint) matches(v string) bool {
	for _, cmp := range c {
		v := v
		if !packageEpoch.MatchString(cmp.version) {
			v = packageEpoch.ReplaceAllString(v, "") // nobody asking for bind9 >=9.18 thinks of it
		}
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
