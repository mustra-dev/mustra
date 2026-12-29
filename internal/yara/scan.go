package yara

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// MaxMatchesPerString caps how many matches of one string are recorded
// (and counted by #a) in one scan. libyara's own cap is far higher, but a
// string matching ten thousand times has said all it is going to say.
const MaxMatchesPerString = 10000

// hexBudget bounds backtracking over jumps for one hex string in one scan.
const hexBudget = 20_000_000

type strKind int

const (
	strText strKind = iota
	strHex
	strRegex
)

type stringDef struct {
	name       string // internal; anonymous strings get $#n
	display    string // as written: $a or $
	line, col  int
	kind       strKind
	text       []byte
	hex        [][]hexTok
	regexSrc   string
	regexFlags string
	re         *regexp.Regexp
	nocase     bool
	wide       bool
	ascii      bool
	fullword   bool
	// xor matches the string under any key from xorMin to xorMax.
	xor            bool
	xorMin, xorMax byte
	// base64 and base64wide search for its encodings (patterns) instead.
	base64, base64wide bool
	alphabet           string
	patterns           [][]byte
}

func (s *stringDef) kindName() string {
	return [...]string{"text string", "hex string", "regular expression"}[s.kind]
}

var highByteEscape = regexp.MustCompile(`\\x([89a-fA-F][0-9a-fA-F])`)

func (s *stringDef) compileRegex() error {
	if m := highByteEscape.FindStringSubmatch(s.regexSrc); m != nil {
		return fmt.Errorf("\\x%s: bytes above 0x7F are not supported in regular expressions (RE2 matches text); use a hex string", m[1])
	}
	flags := ""
	if strings.Contains(s.regexFlags, "i") || s.nocase {
		flags += "i"
	}
	if strings.Contains(s.regexFlags, "s") {
		flags += "s"
	}
	src := s.regexSrc
	if flags != "" {
		src = "(?" + flags + ")" + src
	}
	re, err := regexp.Compile(src)
	if err != nil {
		msg := err.Error()
		if i := strings.LastIndex(msg, ": "); i >= 0 && strings.HasPrefix(msg, "error parsing regexp") {
			msg = msg[len("error parsing regexp: "):]
		}
		return fmt.Errorf("%s (Go RE2 syntax: no backreferences or lookaround)", msg)
	}
	s.re = re
	return nil
}

type strMatch struct {
	off int
	n   int
}

// StringMatch is one occurrence of a string in scanned data. Data is the
// matched bytes, cut to the length the caller asked for.
type StringMatch struct {
	ID     string `json:"id"`
	Offset int64  `json:"offset"`
	Length int    `json:"length"`
	Data   []byte `json:"data,omitempty"`
}

// Match is one rule that matched.
type Match struct {
	Rule    string        `json:"rule"`
	Tags    []string      `json:"tags,omitempty"`
	Meta    []Meta        `json:"meta,omitempty"`
	Strings []StringMatch `json:"strings,omitempty"`
}

// ScanOptions bounds what a match reports.
type ScanOptions struct {
	// MaxStrings is how many string occurrences a match lists (default 20).
	MaxStrings int
	// MaxData is how many bytes of each occurrence are kept (default 64).
	MaxData int
}

// scanner holds per-buffer state shared by every rule: the lower-cased
// copy for nocase strings is made at most once.
type scanner struct {
	data  []byte
	lower []byte
	delta []byte // for xor strings
}

func (sc *scanner) lowered() []byte {
	if sc.lower == nil {
		sc.lower = bytes.ToLower(asciiOnly(sc.data))
	}
	return sc.lower
}

// asciiOnly guards bytes.ToLower against treating the data as UTF-8 and
// changing its length: only A-Z are folded, as libyara does.
func asciiOnly(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		out[i] = c
	}
	return out
}

// Scan evaluates every rule against data and returns the ones that match.
func (rs *Ruleset) Scan(data []byte, opt ScanOptions) []Match {
	if opt.MaxStrings <= 0 {
		opt.MaxStrings = 20
	}
	if opt.MaxData <= 0 {
		opt.MaxData = 64
	}
	sc := &scanner{data: data}
	var out []Match
	for _, r := range rs.Rules {
		matches := make([][]strMatch, len(r.strs))
		for i, s := range r.strs {
			matches[i] = sc.find(s)
		}
		v := r.cond.eval(&evalCtx{data: data, matches: matches})
		if !v.def || v.i == 0 {
			continue
		}
		m := Match{Rule: r.Name, Tags: r.Tags, Meta: r.Meta}
		for i, s := range r.strs {
			for _, sm := range matches[i] {
				if len(m.Strings) >= opt.MaxStrings {
					break
				}
				end := sm.off + sm.n
				if sm.n > opt.MaxData {
					end = sm.off + opt.MaxData
				}
				m.Strings = append(m.Strings, StringMatch{ID: s.display, Offset: int64(sm.off), Length: sm.n,
					Data: append([]byte(nil), data[sm.off:end]...)})
			}
		}
		out = append(out, m)
	}
	return out
}

func (sc *scanner) find(s *stringDef) []strMatch {
	switch s.kind {
	case strText:
		if len(s.patterns) > 0 {
			var out []strMatch
			for _, p := range s.patterns {
				out = sc.findText(p, false, false, false, out)
			}
			return inOrder(out)
		}
		find := func(pat []byte, wide bool, out []strMatch) []strMatch {
			if s.xor {
				return sc.findXor(pat, s.xorMin, s.xorMax, s.fullword, wide, out)
			}
			return sc.findText(pat, s.nocase, s.fullword, wide, out)
		}
		var out []strMatch
		if s.ascii {
			out = find(s.text, false, out)
		}
		if s.wide {
			out = find(widen(s.text), true, out)
		}
		if s.ascii && s.wide {
			out = inOrder(out)
		}
		return out
	case strHex:
		return sc.findHex(s.hex)
	default:
		var out []strMatch
		for _, loc := range s.re.FindAllIndex(sc.data, MaxMatchesPerString) {
			if loc[1] == loc[0] {
				continue
			}
			if s.fullword && !isFullword(sc.data, loc[0], loc[1], false) {
				continue
			}
			out = append(out, strMatch{loc[0], loc[1] - loc[0]})
		}
		return out
	}
}

func isAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// isFullword reports whether the match is delimited by non-alphanumeric
// characters (or the edges of the data).
func isFullword(data []byte, start, end int, wide bool) bool {
	if wide {
		if start >= 2 && isAlnum(data[start-2]) && data[start-1] == 0 {
			return false
		}
		if end+1 < len(data) && isAlnum(data[end]) && data[end+1] == 0 {
			return false
		}
		return true
	}
	if start > 0 && isAlnum(data[start-1]) {
		return false
	}
	if end < len(data) && isAlnum(data[end]) {
		return false
	}
	return true
}

func (sc *scanner) findText(pat []byte, nocase, fullword, wide bool, out []strMatch) []strMatch {
	hay := sc.data
	if nocase {
		hay = sc.lowered()
		pat = asciiOnly(pat)
	}
	for from := 0; from <= len(hay)-len(pat) && len(out) < MaxMatchesPerString; {
		i := bytes.Index(hay[from:], pat)
		if i < 0 {
			break
		}
		at := from + i
		if !fullword || isFullword(sc.data, at, at+len(pat), wide) {
			out = append(out, strMatch{at, len(pat)})
		}
		from = at + 1
	}
	return out
}

func (sc *scanner) findHex(variants [][]hexTok) []strMatch {
	var out []strMatch
	budget := hexBudget
	data := sc.data
	prefixes := make([][]byte, len(variants))
	for i, v := range variants {
		prefixes[i] = literalPrefix(v)
	}
	// Candidate offsets: where any variant could start. With a literal
	// prefix in every variant the search jumps between candidates.
	allAnchored := true
	for _, p := range prefixes {
		if len(p) == 0 {
			allAnchored = false
		}
	}
	pos := 0
	for pos < len(data) && len(out) < MaxMatchesPerString && budget > 0 {
		if allAnchored {
			next := -1
			for _, p := range prefixes {
				if i := bytes.Index(data[pos:], p); i >= 0 && (next < 0 || pos+i < next) {
					next = pos + i
				}
			}
			if next < 0 {
				break
			}
			pos = next
		}
		for _, v := range variants {
			budget--
			if e := matchSeq(v, data, pos, &budget); e >= 0 {
				out = append(out, strMatch{pos, e - pos})
				break
			}
		}
		pos++
	}
	return out
}

// --- condition evaluation ----------------------------------------------------

type exprKind int

const (
	kBool exprKind = iota
	kInt
)

// val is a condition value. def false is YARA's "undefined": reading
// past the end of the data, or the tenth match of a string found twice.
type val struct {
	i   int64
	def bool
}

func boolVal(b bool) val {
	if b {
		return val{1, true}
	}
	return val{0, true}
}

var undef = val{}

type evalCtx struct {
	data    []byte
	matches [][]strMatch
}

type expr interface {
	kind() exprKind
	eval(*evalCtx) val
}

type boolLit struct{ v bool }

func (e *boolLit) kind() exprKind    { return kBool }
func (e *boolLit) eval(*evalCtx) val { return boolVal(e.v) }

type intLit struct{ v int64 }

func (e *intLit) kind() exprKind    { return kInt }
func (e *intLit) eval(*evalCtx) val { return val{e.v, true} }

type filesizeExpr struct{}

func (e *filesizeExpr) kind() exprKind      { return kInt }
func (e *filesizeExpr) eval(c *evalCtx) val { return val{int64(len(c.data)), true} }

type strRef struct{ idx int }

func (e *strRef) kind() exprKind      { return kBool }
func (e *strRef) eval(c *evalCtx) val { return boolVal(len(c.matches[e.idx]) > 0) }

type strCount struct{ idx int }

func (e *strCount) kind() exprKind      { return kInt }
func (e *strCount) eval(c *evalCtx) val { return val{int64(len(c.matches[e.idx])), true} }

type strPos struct {
	idx    int
	i      expr
	length bool
}

func (e *strPos) kind() exprKind { return kInt }
func (e *strPos) eval(c *evalCtx) val {
	n := e.i.eval(c)
	if !n.def || n.i < 1 || n.i > int64(len(c.matches[e.idx])) {
		return undef
	}
	m := c.matches[e.idx][n.i-1]
	if e.length {
		return val{int64(m.n), true}
	}
	return val{int64(m.off), true}
}

type strAt struct {
	idx int
	at  expr
}

func (e *strAt) kind() exprKind { return kBool }
func (e *strAt) eval(c *evalCtx) val {
	at := e.at.eval(c)
	if !at.def {
		return undef
	}
	for _, m := range c.matches[e.idx] {
		if int64(m.off) == at.i {
			return boolVal(true)
		}
	}
	return boolVal(false)
}

type strIn struct {
	idx    int
	lo, hi expr
}

func (e *strIn) kind() exprKind { return kBool }
func (e *strIn) eval(c *evalCtx) val {
	lo, hi := e.lo.eval(c), e.hi.eval(c)
	if !lo.def || !hi.def {
		return undef
	}
	for _, m := range c.matches[e.idx] {
		if int64(m.off) >= lo.i && int64(m.off) <= hi.i {
			return boolVal(true)
		}
	}
	return boolVal(false)
}

type quant int

const (
	qN quant = iota
	qAny
	qAll
	qNone
)

type ofExpr struct {
	quant quant
	n     expr
	set   []int
}

func (e *ofExpr) kind() exprKind { return kBool }
func (e *ofExpr) eval(c *evalCtx) val {
	found := 0
	for _, i := range e.set {
		if len(c.matches[i]) > 0 {
			found++
		}
	}
	switch e.quant {
	case qAny:
		return boolVal(found > 0)
	case qAll:
		return boolVal(found == len(e.set))
	case qNone:
		return boolVal(found == 0)
	}
	n := e.n.eval(c)
	if !n.def {
		return undef
	}
	return boolVal(int64(found) >= n.i)
}

type notExpr struct{ x expr }

func (e *notExpr) kind() exprKind { return kBool }
func (e *notExpr) eval(c *evalCtx) val {
	v := e.x.eval(c)
	if !v.def {
		return undef
	}
	return boolVal(v.i == 0)
}

type logicExpr struct {
	or   bool
	l, r expr
}

func (e *logicExpr) kind() exprKind { return kBool }
func (e *logicExpr) eval(c *evalCtx) val {
	l := e.l.eval(c)
	if e.or && l.def && l.i != 0 {
		return boolVal(true)
	}
	if !e.or && l.def && l.i == 0 {
		return boolVal(false)
	}
	r := e.r.eval(c)
	if e.or {
		if r.def && r.i != 0 {
			return boolVal(true)
		}
		if l.def && r.def {
			return boolVal(false)
		}
		return undef
	}
	if r.def && r.i == 0 {
		return boolVal(false)
	}
	if l.def && r.def {
		return boolVal(true)
	}
	return undef
}

type cmpExpr struct {
	op   string
	l, r expr
}

func (e *cmpExpr) kind() exprKind { return kBool }
func (e *cmpExpr) eval(c *evalCtx) val {
	l, r := e.l.eval(c), e.r.eval(c)
	if !l.def || !r.def {
		return undef
	}
	if e.l.kind() == kBool {
		// booleans compare by truth, not by representation
		l.i, r.i = b2i(l.i != 0), b2i(r.i != 0)
	}
	switch e.op {
	case "==":
		return boolVal(l.i == r.i)
	case "!=":
		return boolVal(l.i != r.i)
	case "<":
		return boolVal(l.i < r.i)
	case "<=":
		return boolVal(l.i <= r.i)
	case ">":
		return boolVal(l.i > r.i)
	default:
		return boolVal(l.i >= r.i)
	}
}

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

type binExpr struct {
	op   string
	l, r expr
}

func (e *binExpr) kind() exprKind { return kInt }
func (e *binExpr) eval(c *evalCtx) val {
	l, r := e.l.eval(c), e.r.eval(c)
	if !l.def || !r.def {
		return undef
	}
	switch e.op {
	case "+":
		return val{l.i + r.i, true}
	case "-":
		return val{l.i - r.i, true}
	case "*":
		return val{l.i * r.i, true}
	case "\\":
		if r.i == 0 {
			return undef
		}
		return val{l.i / r.i, true}
	case "%":
		if r.i == 0 {
			return undef
		}
		return val{l.i % r.i, true}
	case "&":
		return val{l.i & r.i, true}
	case "|":
		return val{l.i | r.i, true}
	case "^":
		return val{l.i ^ r.i, true}
	case "<<":
		if r.i < 0 || r.i > 63 {
			return val{0, true}
		}
		return val{l.i << uint(r.i), true}
	default: // >>
		if r.i < 0 || r.i > 63 {
			return val{0, true}
		}
		return val{l.i >> uint(r.i), true}
	}
}

type unaryExpr struct {
	op string
	x  expr
}

func (e *unaryExpr) kind() exprKind { return kInt }
func (e *unaryExpr) eval(c *evalCtx) val {
	v := e.x.eval(c)
	if !v.def {
		return undef
	}
	if e.op == "-" {
		return val{-v.i, true}
	}
	return val{^v.i, true}
}

type readExpr struct {
	size   int
	signed bool
	be     bool
	off    expr
}

func (e *readExpr) kind() exprKind { return kInt }
func (e *readExpr) eval(c *evalCtx) val {
	o := e.off.eval(c)
	if !o.def || o.i < 0 || o.i+int64(e.size) > int64(len(c.data)) {
		return undef
	}
	b := c.data[o.i : o.i+int64(e.size)]
	var u uint64
	switch e.size {
	case 1:
		u = uint64(b[0])
	case 2:
		if e.be {
			u = uint64(binary.BigEndian.Uint16(b))
		} else {
			u = uint64(binary.LittleEndian.Uint16(b))
		}
	default:
		if e.be {
			u = uint64(binary.BigEndian.Uint32(b))
		} else {
			u = uint64(binary.LittleEndian.Uint32(b))
		}
	}
	if !e.signed {
		return val{int64(u), true}
	}
	switch e.size {
	case 1:
		return val{int64(int8(u)), true}
	case 2:
		return val{int64(int16(u)), true}
	}
	return val{int64(int32(u)), true}
}

// Printable renders matched bytes for a report: printable ASCII as is,
// everything else as \xNN, so a match in a binary is still readable and
// never carries raw control bytes into a log line or a web page.
func Printable(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7F && c != '\\' {
			sb.WriteByte(c)
		} else {
			sb.WriteString(`\x` + strconv.FormatUint(uint64(c)|0x100, 16)[1:])
		}
	}
	return sb.String()
}
