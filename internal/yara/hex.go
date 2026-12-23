package yara

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// A hex string is compiled into one or more flat sequences of byte tests
// and jumps: alternatives are expanded up front, so matching is a simple
// backtracking walk over jumps with no allocation per attempt.

type hexKind int

const (
	hByte hexKind = iota
	hJump
	hAlt
)

type hexTok struct {
	kind     hexKind
	val      byte
	mask     byte
	not      bool
	min, max int // jump; max < 0 is unbounded
	alts     [][]hexTok
}

const maxHexVariants = 256

// parseHex parses the body of { ... }.
func parseHex(body string) ([][]hexTok, error) {
	hp := &hexParser{s: body}
	seq, err := hp.seq(false)
	if err != nil {
		return nil, err
	}
	hp.skip()
	if hp.i < len(hp.s) {
		return nil, fmt.Errorf("unexpected %q", hp.s[hp.i])
	}
	if len(seq) == 0 {
		return nil, errors.New("empty hex string")
	}
	if seq[0].kind == hJump || seq[len(seq)-1].kind == hJump {
		return nil, errors.New("a hex string cannot start or end with a jump")
	}
	variants, err := expand(seq)
	if err != nil {
		return nil, err
	}
	for _, v := range variants {
		bytes := 0
		for _, t := range v {
			if t.kind == hByte {
				bytes++
			}
		}
		if bytes == 0 {
			return nil, errors.New("a hex string needs at least one byte")
		}
	}
	return variants, nil
}

type hexParser struct {
	s string
	i int
}

func (h *hexParser) skip() {
	for h.i < len(h.s) {
		switch {
		case strings.ContainsRune(" \t\r\n", rune(h.s[h.i])):
			h.i++
		case strings.HasPrefix(h.s[h.i:], "//"):
			for h.i < len(h.s) && h.s[h.i] != '\n' {
				h.i++
			}
		case strings.HasPrefix(h.s[h.i:], "/*"):
			end := strings.Index(h.s[h.i+2:], "*/")
			if end < 0 {
				h.i = len(h.s)
				return
			}
			h.i += end + 4
		default:
			return
		}
	}
}

func isHexDigit(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func (h *hexParser) seq(inAlt bool) ([]hexTok, error) {
	var out []hexTok
	for {
		h.skip()
		if h.i >= len(h.s) {
			return out, nil
		}
		c := h.s[h.i]
		switch {
		case c == '|' || c == ')':
			if !inAlt {
				return nil, fmt.Errorf("unexpected %q outside an alternative", c)
			}
			return out, nil
		case c == '(':
			h.i++
			var alts [][]hexTok
			for {
				a, err := h.seq(true)
				if err != nil {
					return nil, err
				}
				if len(a) == 0 {
					return nil, errors.New("empty alternative")
				}
				alts = append(alts, a)
				h.skip()
				if h.i >= len(h.s) {
					return nil, errors.New("unterminated alternative")
				}
				if h.s[h.i] == '|' {
					h.i++
					continue
				}
				h.i++ // ')'
				break
			}
			out = append(out, hexTok{kind: hAlt, alts: alts})
		case c == '[':
			end := strings.IndexByte(h.s[h.i:], ']')
			if end < 0 {
				return nil, errors.New("unterminated jump")
			}
			spec := strings.TrimSpace(h.s[h.i+1 : h.i+end])
			h.i += end + 1
			j, err := parseJump(spec)
			if err != nil {
				return nil, err
			}
			if inAlt && j.max < 0 {
				return nil, errors.New("unbounded jumps are not allowed inside alternatives")
			}
			if len(out) > 0 && out[len(out)-1].kind == hJump {
				prev := &out[len(out)-1]
				prev.min += j.min
				if prev.max < 0 || j.max < 0 {
					prev.max = -1
				} else {
					prev.max += j.max
				}
			} else {
				out = append(out, j)
			}
		case c == '~':
			h.i++
			t, err := h.byteTok()
			if err != nil {
				return nil, err
			}
			if t.mask == 0 {
				return nil, errors.New("~?? is not allowed")
			}
			t.not = true
			out = append(out, t)
		default:
			t, err := h.byteTok()
			if err != nil {
				return nil, err
			}
			out = append(out, t)
		}
	}
}

func (h *hexParser) byteTok() (hexTok, error) {
	if h.i+2 > len(h.s) {
		return hexTok{}, errors.New("a hex byte needs two digits")
	}
	hi, lo := h.s[h.i], h.s[h.i+1]
	t := hexTok{kind: hByte}
	for k, c := range []byte{hi, lo} {
		shift := uint(4 * (1 - k))
		switch {
		case c == '?':
		case isHexDigit(c):
			v, _ := strconv.ParseUint(string(c), 16, 8)
			t.val |= byte(v) << shift
			t.mask |= 0xF << shift
		default:
			return hexTok{}, fmt.Errorf("invalid hex byte %q", string([]byte{hi, lo}))
		}
	}
	h.i += 2
	return t, nil
}

func parseJump(spec string) (hexTok, error) {
	t := hexTok{kind: hJump, max: -1}
	if spec == "-" {
		return t, nil
	}
	lo, hi, ranged := strings.Cut(spec, "-")
	lo, hi = strings.TrimSpace(lo), strings.TrimSpace(hi)
	if lo != "" {
		v, err := strconv.Atoi(lo)
		if err != nil || v < 0 {
			return t, fmt.Errorf("invalid jump [%s]", spec)
		}
		t.min = v
	}
	switch {
	case !ranged:
		t.max = t.min
	case hi != "":
		v, err := strconv.Atoi(hi)
		if err != nil || v < t.min {
			return t, fmt.Errorf("invalid jump [%s]", spec)
		}
		t.max = v
	}
	return t, nil
}

// expand turns alternatives into separate flat sequences.
func expand(seq []hexTok) ([][]hexTok, error) {
	out := [][]hexTok{nil}
	for _, t := range seq {
		if t.kind != hAlt {
			for i := range out {
				out[i] = appendTok(out[i], t)
			}
			continue
		}
		var next [][]hexTok
		for _, alt := range t.alts {
			altVariants, err := expand(alt)
			if err != nil {
				return nil, err
			}
			for _, prefix := range out {
				for _, av := range altVariants {
					v := append(append([]hexTok{}, prefix...), nil...)
					for _, at := range av {
						v = appendTok(v, at)
					}
					next = append(next, v)
					if len(next) > maxHexVariants {
						return nil, fmt.Errorf("more than %d alternative combinations", maxHexVariants)
					}
				}
			}
		}
		out = next
	}
	return out, nil
}

// appendTok appends, merging adjacent jumps.
func appendTok(seq []hexTok, t hexTok) []hexTok {
	if t.kind == hJump && len(seq) > 0 && seq[len(seq)-1].kind == hJump {
		prev := seq[len(seq)-1]
		prev.min += t.min
		if prev.max < 0 || t.max < 0 {
			prev.max = -1
		} else {
			prev.max += t.max
		}
		out := append(append([]hexTok{}, seq[:len(seq)-1]...), prev)
		return out
	}
	return append(seq, t)
}

func (t hexTok) matches(b byte) bool {
	eq := b&t.mask == t.val&t.mask
	return eq != t.not
}

// matchSeq returns the end of a match of seq starting at pos, or -1.
// Jumps try the shortest distance first. budget bounds backtracking.
func matchSeq(seq []hexTok, data []byte, pos int, budget *int) int {
	for i, t := range seq {
		if t.kind == hByte {
			if pos >= len(data) || !t.matches(data[pos]) {
				return -1
			}
			pos++
			continue
		}
		// a jump: try every distance in range
		maxN := t.max
		if maxN < 0 || pos+maxN > len(data) {
			maxN = len(data) - pos
		}
		for n := t.min; n <= maxN; n++ {
			*budget--
			if *budget <= 0 {
				return -1
			}
			if e := matchSeq(seq[i+1:], data, pos+n, budget); e >= 0 {
				return e
			}
		}
		return -1
	}
	return pos
}

// literalPrefix is the run of exact bytes a sequence starts with, used to
// find candidate offsets with a fast search instead of testing each one.
func literalPrefix(seq []hexTok) []byte {
	var out []byte
	for _, t := range seq {
		if t.kind != hByte || t.mask != 0xFF || t.not {
			break
		}
		out = append(out, t.val)
	}
	return out
}
