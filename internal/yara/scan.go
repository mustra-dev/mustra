package yara

import (
	"bytes"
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

func (s *stringDef) compileRegex() (err error) {
	s.re, err = compileRegex(s.regexSrc, strings.Contains(s.regexFlags, "i") || s.nocase, strings.Contains(s.regexFlags, "s"))
	return err
}

func compileRegex(src string, nocase, dotAll bool) (*regexp.Regexp, error) {
	if m := highByteEscape.FindStringSubmatch(src); m != nil {
		return nil, fmt.Errorf("\\x%s: bytes above 0x7F are not supported in regular expressions (RE2 matches text); use a hex string", m[1])
	}
	flags := ""
	if nocase {
		flags += "i"
	}
	if dotAll {
		flags += "s"
	}
	if flags != "" {
		src = "(?" + flags + ")" + src
	}
	re, err := regexp.Compile(src)
	if err != nil {
		msg := err.Error()
		if i := strings.LastIndex(msg, ": "); i >= 0 && strings.HasPrefix(msg, "error parsing regexp") {
			msg = msg[len("error parsing regexp: "):]
		}
		return nil, fmt.Errorf("%s (Go RE2 syntax: no backreferences or lookaround)", msg)
	}
	return re, nil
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

// NotEvaluated is one rule whose answer is unknown, which is neither a
// match nor the absence of one.
type NotEvaluated struct {
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
}

// Result is what a scan found.
type Result struct {
	Matches      []Match
	NotEvaluated []NotEvaluated
}

// ScanOptions bounds what a match reports.
type ScanOptions struct {
	// MaxStrings is how many string occurrences a match lists (default 20).
	MaxStrings int
	// MaxData is how many bytes of each occurrence are kept (default 64).
	MaxData int
	// Stop ends the scan early when it returns true; the rules not yet
	// decided are then reported as not evaluated.
	Stop func() bool
}

// The reasons a rule is not evaluated.
const (
	ReasonStopped = "the scan was stopped first"
	reasonHex     = "a hex string with jumps takes too many steps here"
	reasonMatches = "its strings match too many times in this process"
	reasonHeaders = "the file's headers are too large or repetitive to read"
	reasonSpan    = "it reads a longer stretch of memory than a scan allows"
)

type ruleState int

const (
	ruleUnknown ruleState = iota
	ruleTrue
	ruleFalse
	ruleNotEvaluated
)

type ruleResult struct {
	state  ruleState
	reason string
	match  *Match
}

// Buffer is the content of one file, with what the rules looked at so far
// kept for the ones that follow: the lower-cased copy, parsed headers,
// digests, and the outcome of rules that several rules refer to.
type Buffer struct {
	data    []byte
	lower   []byte
	delta   []byte // for xor strings
	pe      *peFile
	elf     *elfFile
	digests map[string]val
	results map[string]*ruleResult
	mem     *MemoryScan // set when this is a process, not a file
}

// NewBuffer prepares data for scanning. The data must not change while the
// buffer is in use.
func NewBuffer(data []byte) *Buffer { return &Buffer{data: data} }

// exactly returns the n bytes at off, if they are all there.
func (sc *Buffer) exactly(off int64, n int) ([]byte, bool) {
	if off < 0 || n < 0 {
		return nil, false
	}
	if sc.mem != nil {
		b := make([]byte, n)
		return b, sc.mem.read(uint64(off), b)
	}
	if int64(n) > int64(len(sc.data)) || off > int64(len(sc.data)-n) {
		return nil, false
	}
	return sc.data[off : off+int64(n)], true
}

// span returns up to n bytes from off, for the functions that take an
// offset and a size. As in libyara, a file cuts the size short and a
// start outside of it is undefined.
func (c *evalCtx) span(off, n int64) ([]byte, bool) {
	if off < 0 || n < 0 {
		return nil, false
	}
	if c.b.mem != nil {
		if n > maxMemorySpan {
			c.abort = reasonSpan
			return nil, false
		}
		if !c.spend(1 + n/16) {
			return nil, false
		}
		return c.b.exactly(off, int(n))
	}
	size := int64(len(c.b.data))
	if off >= size {
		return nil, false
	}
	n = min(n, size-off)
	if !c.spend(1 + n/16) {
		return nil, false
	}
	return c.b.data[off : off+n], true
}

func (sc *Buffer) lowered() []byte {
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

// Scan evaluates the rules against data and returns the ones that match,
// and the ones it could not decide.
func (rs *Ruleset) Scan(data []byte, opt ScanOptions) Result {
	return rs.ScanBuffer(NewBuffer(data), opt)
}

// ScanBuffer is Scan for data that several rulesets are matched against.
func (rs *Ruleset) ScanBuffer(b *Buffer, opt ScanOptions) Result {
	if opt.MaxStrings <= 0 {
		opt.MaxStrings = 20
	}
	if opt.MaxData <= 0 {
		opt.MaxData = 64
	}
	var out Result
	// Nothing matches unless every global rule does.
	unsure := ""
	for _, r := range rs.all {
		if !r.Global {
			continue
		}
		switch res := b.run(r, opt); res.state {
		case ruleFalse:
			return out
		case ruleNotEvaluated:
			unsure = "the global rule " + r.Name + " could not be evaluated: " + res.reason
		}
	}
	for _, r := range rs.Rules {
		res := b.run(r, opt)
		switch {
		case res.state == ruleNotEvaluated:
			out.NotEvaluated = append(out.NotEvaluated, NotEvaluated{r.Name, res.reason})
		case res.state == ruleTrue && unsure != "":
			out.NotEvaluated = append(out.NotEvaluated, NotEvaluated{r.Name, unsure})
		case res.state == ruleTrue:
			out.Matches = append(out.Matches, *res.match)
		}
	}
	return out
}

// run evaluates one rule, once per buffer.
func (b *Buffer) run(r *Rule, opt ScanOptions) *ruleResult {
	if res := b.results[r.key]; res != nil {
		return res
	}
	res := &ruleResult{state: ruleFalse}
	c := &evalCtx{b: b, matches: make([][]strMatch, len(r.strs)), searched: make([]bool, len(r.strs)),
		strs: r.strs, vars: make([]val, r.slots), stop: opt.Stop, nextLook: stopEvery,
		rule: func(dep *Rule) ruleState { return b.run(dep, opt).state }}
	if b.mem != nil {
		b.mem.prepare(c, r)
	} else if opt.Stop != nil && opt.Stop() {
		c.abort = ReasonStopped
	}
	ok := c.abort == "" && truth(r.cond.eval(c), r.cond.kind())
	switch {
	case c.abort != "":
		res.state, res.reason = ruleNotEvaluated, c.abort
	case ok:
		res.state = ruleTrue
		res.match = c.report(r, opt)
	}
	if b.results == nil {
		b.results = map[string]*ruleResult{}
	}
	b.results[r.key] = res
	return res
}

// report lists where the strings of a matching rule were found.
func (c *evalCtx) report(r *Rule, opt ScanOptions) *Match {
	m := &Match{Rule: r.Name, Tags: r.Tags, Meta: r.Meta}
	for i, s := range r.strs {
		if len(m.Strings) >= opt.MaxStrings {
			break
		}
		for _, sm := range c.found(i) {
			if len(m.Strings) >= opt.MaxStrings {
				break
			}
			hit := StringMatch{ID: s.display, Offset: int64(sm.off), Length: sm.n}
			if c.b.mem == nil {
				hit.Data = append([]byte(nil), c.b.data[sm.off:sm.off+min(sm.n, opt.MaxData)]...)
			}
			m.Strings = append(m.Strings, hit)
		}
	}
	if len(r.strs) > 0 {
		return m
	}
	// A rule made only of other rules says where those matched.
	for _, u := range r.uses {
		dep := c.b.results[u.key]
		if dep == nil || dep.match == nil {
			continue
		}
		for _, hit := range dep.match.Strings[:min(len(dep.match.Strings), opt.MaxStrings-len(m.Strings))] {
			if len(u.strs) > 0 {
				hit.ID = u.Name + " " + hit.ID
			}
			m.Strings = append(m.Strings, hit)
		}
	}
	return m
}

// found returns where a string of the rule is in the data. Strings are
// searched for when the condition gets to them, so that a rule that first
// asks for a file type costs nothing on other files.
func (c *evalCtx) found(idx int) []strMatch {
	if idx < 0 {
		idx = c.cur
	}
	if !c.searched[idx] {
		c.searched[idx] = true
		if c.stop != nil && c.stop() {
			c.abort = ReasonStopped
			return nil
		}
		budget := hexBudget
		c.matches[idx] = c.b.find(c.strs[idx], &budget)
		if budget <= 0 {
			c.abort = reasonHex
		}
	}
	return c.matches[idx]
}

// find searches for one string. hexLeft is what is left of the hex string
// budget; when it runs out the matches are incomplete.
func (sc *Buffer) find(s *stringDef, hexLeft *int) []strMatch {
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
		return sc.findHex(s.hex, hexLeft)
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

func (sc *Buffer) findText(pat []byte, nocase, fullword, wide bool, out []strMatch) []strMatch {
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

func (sc *Buffer) findHex(variants [][]hexTok, budget *int) []strMatch {
	var out []strMatch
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
	for pos < len(data) && len(out) < MaxMatchesPerString && *budget > 0 {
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
			if e := matchSeq(v, data, pos, budget); e >= 0 {
				out = append(out, strMatch{pos, e - pos})
				break
			}
		}
		pos++
	}
	return out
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
