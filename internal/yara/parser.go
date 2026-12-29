package yara

import (
	"fmt"
	"regexp"
	"strings"
)

// Error is a compile error at a position in the source. Line and Col are
// 1-based; Rule names the rule it was found in, when there was one.
type Error struct {
	Line int    `json:"line"`
	Col  int    `json:"column"`
	Rule string `json:"rule,omitempty"`
	Msg  string `json:"message"`
}

func (e *Error) Error() string {
	if e.Rule != "" {
		return fmt.Sprintf("line %d, column %d (rule %s): %s", e.Line, e.Col, e.Rule, e.Msg)
	}
	return fmt.Sprintf("line %d, column %d: %s", e.Line, e.Col, e.Msg)
}

// Meta is one meta entry, kept in source order.
type Meta struct {
	Key   string `json:"key"`
	Value any    `json:"value"`
}

// Rule is one compiled rule.
type Rule struct {
	Name string
	Tags []string
	Meta []Meta
	// Source is the rule's own text, from "rule" to its closing brace, so
	// a file of many rules can be stored and edited one rule at a time.
	Source string
	Line   int

	strs []*stringDef
	cond expr
}

// MetaString returns the first meta value under key as a string.
func (r *Rule) MetaString(key string) string {
	for _, m := range r.Meta {
		if strings.EqualFold(m.Key, key) {
			if s, ok := m.Value.(string); ok {
				return s
			}
			return fmt.Sprint(m.Value)
		}
	}
	return ""
}

// Ruleset is the rules that compiled.
type Ruleset struct {
	Rules []*Rule
}

// Parse compiles every rule in src. A rule with an error is left out and
// the error reported; the others are still returned, so an import can say
// exactly which rules of a file were refused and why.
func Parse(src string) (*Ruleset, []*Error) {
	p := &parser{lx: newLexer(src), src: src}
	rs := &Ruleset{}
	var errs []*Error
	names := map[string]bool{}
	for {
		r, err, done := p.parseTopLevel()
		if err != nil {
			errs = append(errs, err)
			if !p.resync() {
				break
			}
			continue
		}
		if done {
			break
		}
		if names[r.Name] {
			errs = append(errs, &Error{Line: r.Line, Col: 1, Rule: r.Name, Msg: "duplicate rule name " + r.Name})
			continue
		}
		names[r.Name] = true
		rs.Rules = append(rs.Rules, r)
	}
	return rs, errs
}

// Compile is Parse for callers that want all or nothing: the first error,
// if there is one.
func Compile(src string) (*Ruleset, error) {
	rs, errs := Parse(src)
	if len(errs) > 0 {
		return nil, errs[0]
	}
	if len(rs.Rules) == 0 {
		return nil, &Error{Line: 1, Col: 1, Msg: "no rules found"}
	}
	return rs, nil
}

type parser struct {
	lx     *lexer
	src    string
	tok    token
	have   bool
	rule   string
	strs   []*stringDef
	byName map[string]int
	used   map[int]bool
	anon   int
}

// bail carries a compile error out of the recursive descent to the rule
// boundary, where parsing resumes at the next rule.
type bail struct{ err *Error }

func (p *parser) fail(t token, format string, args ...any) {
	panic(bail{&Error{Line: t.line, Col: t.col, Rule: p.rule, Msg: fmt.Sprintf(format, args...)}})
}

func (p *parser) peek() token {
	if !p.have {
		t, err := p.lx.next()
		if err != nil {
			err.Rule = p.rule
			panic(bail{err})
		}
		p.tok, p.have = t, true
	}
	return p.tok
}

func (p *parser) take() token {
	t := p.peek()
	p.have = false
	return t
}

func (p *parser) is(kind tokKind, text string) bool {
	t := p.peek()
	return t.kind == kind && t.text == text
}

func (p *parser) expect(kind tokKind, text string) token {
	t := p.take()
	if t.kind != kind || (text != "" && t.text != text) {
		want := text
		if want == "" {
			want = map[tokKind]string{tIdent: "an identifier", tText: "a string", tInt: "a number"}[kind]
		}
		p.fail(t, "expected %s, found %s", want, describe(t))
	}
	return t
}

func describe(t token) string {
	switch t.kind {
	case tEOF:
		return "end of file"
	case tText:
		return fmt.Sprintf("string %q", t.str)
	case tInt:
		return fmt.Sprintf("number %d", t.val)
	case tHex:
		return "hex string"
	case tRegex:
		return "regular expression"
	}
	return fmt.Sprintf("%q", t.text)
}

var ruleStart = regexp.MustCompile(`(?m)^[ \t]*((private|global)[ \t]+)*rule[ \t]`)

// resync moves past a broken rule to the next line that starts one.
func (p *parser) resync() bool {
	from := p.lx.pos
	if p.have && p.tok.end > from {
		from = p.tok.end
	}
	// Never resume inside the same line: the error might be on the
	// "rule" line itself.
	if nl := strings.IndexByte(p.src[from:], '\n'); nl >= 0 {
		from += nl
	} else {
		return false
	}
	loc := ruleStart.FindStringIndex(p.src[from:])
	if loc == nil {
		return false
	}
	p.lx.advance(from + loc[0] - p.lx.pos)
	p.have = false
	p.lx.prev = token{}
	return true
}

func (p *parser) parseTopLevel() (r *Rule, err *Error, done bool) {
	p.rule = ""
	defer func() {
		if x := recover(); x != nil {
			b, ok := x.(bail)
			if !ok {
				panic(x)
			}
			r, err, done = nil, b.err, false
		}
	}()
	t := p.peek()
	switch {
	case t.kind == tEOF:
		return nil, nil, true
	case t.kind == tKeyword && t.text == "import":
		p.take()
		mod := p.peek()
		name := string(mod.str)
		p.fail(t, "import %q: modules are not supported; rules may only use strings, filesize and uintN reads", name)
	case t.kind == tKeyword && t.text == "include":
		p.fail(t, "include is not supported: paste the included rules instead")
	case t.kind == tKeyword && (t.text == "private" || t.text == "global"):
		p.fail(t, "%s rules are not supported: every rule is evaluated and reported on its own", t.text)
	case t.kind == tKeyword && t.text == "rule":
		return p.parseRule(), nil, false
	}
	p.fail(t, "expected \"rule\", found %s", describe(t))
	return nil, nil, false
}

func (p *parser) parseRule() *Rule {
	start := p.expect(tKeyword, "rule")
	name := p.take()
	if name.kind != tIdent {
		p.fail(name, "expected a rule name, found %s", describe(name))
	}
	p.rule = name.text
	r := &Rule{Name: name.text, Line: start.line}
	p.strs, p.byName, p.used, p.anon = nil, map[string]int{}, map[int]bool{}, 0
	if p.is(tPunct, ":") {
		p.take()
		for p.peek().kind == tIdent {
			r.Tags = append(r.Tags, p.take().text)
		}
		if len(r.Tags) == 0 {
			p.fail(p.peek(), "expected a tag after ':'")
		}
	}
	p.expect(tPunct, "{")
	if p.is(tKeyword, "meta") {
		p.take()
		p.expect(tPunct, ":")
		for p.peek().kind == tIdent || (p.peek().kind == tKeyword && !p.is(tKeyword, "strings") && !p.is(tKeyword, "condition")) {
			key := p.take()
			p.expect(tPunct, "=")
			v := p.take()
			switch {
			case v.kind == tText:
				r.Meta = append(r.Meta, Meta{key.text, string(v.str)})
			case v.kind == tInt:
				r.Meta = append(r.Meta, Meta{key.text, v.val})
			case v.kind == tPunct && v.text == "-":
				n := p.expect(tInt, "")
				r.Meta = append(r.Meta, Meta{key.text, -n.val})
			case v.kind == tKeyword && (v.text == "true" || v.text == "false"):
				r.Meta = append(r.Meta, Meta{key.text, v.text == "true"})
			default:
				p.fail(v, "a meta value must be a string, a number, true or false; found %s", describe(v))
			}
		}
	}
	if p.is(tKeyword, "strings") {
		p.take()
		p.expect(tPunct, ":")
		for p.peek().kind == tStringID {
			p.parseString()
		}
		if len(p.strs) == 0 {
			p.fail(p.peek(), "a strings section needs at least one string")
		}
	}
	condTok := p.peek()
	if !p.is(tKeyword, "condition") {
		p.fail(condTok, "expected \"condition\", found %s", describe(condTok))
	}
	p.take()
	p.expect(tPunct, ":")
	r.cond = p.parseExpr()
	end := p.expect(tPunct, "}")
	for i, s := range p.strs {
		if !p.used[i] {
			p.fail(token{line: s.line, col: s.col}, "string %s is not used in the condition", s.name)
		}
	}
	r.strs = p.strs
	r.Source = p.src[start.off:end.end]
	return r
}

func (p *parser) parseString() {
	id := p.take()
	name := id.text
	if strings.HasSuffix(name, "*") {
		p.fail(id, "a string name cannot end in *")
	}
	if name == "$" {
		p.anon++
		// "#" cannot appear in a name written in a rule, so this never
		// collides with one.
		name = fmt.Sprintf("$#%d", p.anon)
	} else if _, dup := p.byName[name]; dup {
		p.fail(id, "duplicate string %s", name)
	}
	p.expect(tPunct, "=")
	v := p.take()
	sd := &stringDef{name: name, display: id.text, line: id.line, col: id.col}
	mods := map[string]bool{}
	allowed := map[string]bool{"private": true}
	switch v.kind {
	case tText:
		if len(v.str) == 0 {
			p.fail(v, "string %s is empty", id.text)
		}
		sd.kind, sd.text = strText, v.str
		for _, m := range []string{"nocase", "wide", "ascii", "fullword", "xor", "base64", "base64wide"} {
			allowed[m] = true
		}
	case tHex:
		toks, err := parseHex(v.text)
		if err != nil {
			p.fail(v, "hex string %s: %s", id.text, err.Error())
		}
		sd.kind, sd.hex = strHex, toks
	case tRegex:
		sd.kind, sd.regexSrc, sd.regexFlags = strRegex, v.text, v.flag
		for _, m := range []string{"nocase", "ascii", "fullword"} {
			allowed[m] = true
		}
	default:
		p.fail(v, "expected a string, hex string or regular expression for %s, found %s", id.text, describe(v))
	}
	for p.peek().kind == tKeyword {
		m := p.peek()
		switch m.text {
		case "nocase", "wide", "ascii", "fullword", "private", "xor", "base64", "base64wide":
		default:
			goto done
		}
		p.take()
		if !allowed[m.text] {
			if m.text == "wide" && sd.kind == strRegex {
				p.fail(m, "wide regular expressions are not supported")
			}
			p.fail(m, "the %s modifier cannot be used on a %s", m.text, sd.kindName())
		}
		if mods[m.text] {
			p.fail(m, "duplicate modifier %s", m.text)
		}
		mods[m.text] = true
		switch m.text {
		case "xor":
			p.parseXorRange(sd)
		case "base64", "base64wide":
			p.parseAlphabet(m, sd)
		}
	}
done:
	for _, c := range illegalModifiers {
		if mods[c[0]] && mods[c[1]] {
			p.fail(v, "the %s and %s modifiers cannot be used together", c[0], c[1])
		}
	}
	sd.xor, sd.base64, sd.base64wide = mods["xor"], mods["base64"], mods["base64wide"]
	sd.nocase, sd.wide, sd.ascii, sd.fullword = mods["nocase"], mods["wide"], mods["ascii"], mods["fullword"]
	if !sd.wide {
		sd.ascii = true
	}
	if sd.base64 || sd.base64wide {
		sd.patterns = sd.base64Patterns()
	}
	if sd.kind == strRegex {
		if err := sd.compileRegex(); err != nil {
			p.fail(v, "regular expression %s: %s", id.text, err.Error())
		}
	}
	p.byName[name] = len(p.strs)
	p.strs = append(p.strs, sd)
}

// illegalModifiers are the pairs YARA refuses on one string.
var illegalModifiers = [][2]string{
	{"xor", "nocase"}, {"xor", "base64"}, {"xor", "base64wide"},
	{"base64", "nocase"}, {"base64", "fullword"},
	{"base64wide", "nocase"}, {"base64wide", "fullword"},
}

// parseXorRange reads what may follow xor: (key) or (min-max).
func (p *parser) parseXorRange(sd *stringDef) {
	sd.xorMin, sd.xorMax = 0, 255
	if !p.is(tPunct, "(") {
		return
	}
	p.take()
	lo := p.expect(tInt, "")
	hi := lo
	if p.is(tPunct, "-") {
		p.take()
		hi = p.expect(tInt, "")
	}
	p.expect(tPunct, ")")
	switch {
	case lo.val < 0 || lo.val > 255:
		p.fail(lo, "an xor key is a byte, 0 to 255; found %d", lo.val)
	case hi.val < 0 || hi.val > 255:
		p.fail(hi, "an xor key is a byte, 0 to 255; found %d", hi.val)
	case lo.val > hi.val:
		p.fail(lo, "the xor range starts above its end")
	}
	sd.xorMin, sd.xorMax = byte(lo.val), byte(hi.val)
}

// parseAlphabet reads the ("...") that may follow base64 and base64wide.
// Both on one string share one alphabet, as in YARA.
func (p *parser) parseAlphabet(m token, sd *stringDef) {
	alphabet := base64Alphabet
	if p.is(tPunct, "(") {
		p.take()
		t := p.expect(tText, "")
		p.expect(tPunct, ")")
		if len(t.str) != 64 {
			p.fail(t, "a base64 alphabet is 64 bytes long; this one is %d", len(t.str))
		}
		alphabet = string(t.str)
	}
	if sd.alphabet != "" && sd.alphabet != alphabet {
		p.fail(m, "base64 and base64wide on one string must use the same alphabet")
	}
	sd.alphabet = alphabet
}

// --- conditions ------------------------------------------------------------

func (p *parser) parseExpr() expr { return p.parseOr() }

func (p *parser) parseOr() expr {
	x := p.parseAnd()
	for p.is(tKeyword, "or") {
		t := p.take()
		y := p.parseAnd()
		p.wantBool(t, x)
		p.wantBool(t, y)
		x = &logicExpr{or: true, l: x, r: y}
	}
	return x
}

func (p *parser) parseAnd() expr {
	x := p.parseNot()
	for p.is(tKeyword, "and") {
		t := p.take()
		y := p.parseNot()
		p.wantBool(t, x)
		p.wantBool(t, y)
		x = &logicExpr{l: x, r: y}
	}
	return x
}

func (p *parser) parseNot() expr {
	if p.is(tKeyword, "not") {
		t := p.take()
		x := p.parseNot()
		p.wantBool(t, x)
		return &notExpr{x: x}
	}
	if p.is(tKeyword, "defined") {
		p.fail(p.peek(), "defined is not supported")
	}
	return p.parseCmp()
}

// wantBool accepts booleans and integers, as YARA does (non-zero is true).
func (p *parser) wantBool(t token, x expr) {}

func (p *parser) wantInt(t token, x expr) {
	if x.kind() != kInt {
		p.fail(t, "%s needs a number on both sides", describe(t))
	}
}

var cmpOps = map[string]bool{"==": true, "!=": true, "<": true, "<=": true, ">": true, ">=": true}

func (p *parser) parseCmp() expr {
	x := p.parseBitOr()
	t := p.peek()
	if t.kind == tPunct && cmpOps[t.text] {
		p.take()
		y := p.parseBitOr()
		if t.text == "==" || t.text == "!=" {
			if x.kind() != y.kind() {
				p.fail(t, "%s compares a number with a boolean", t.text)
			}
		} else {
			p.wantInt(t, x)
			p.wantInt(t, y)
		}
		return &cmpExpr{op: t.text, l: x, r: y}
	}
	if t.kind == tKeyword {
		switch t.text {
		case "contains", "icontains", "startswith", "istartswith", "endswith", "iendswith", "iequals", "matches":
			p.fail(t, "%s works on text values, which come only from modules; it is not supported", t.text)
		}
	}
	return x
}

func (p *parser) binLevel(ops []string, next func() expr) expr {
	x := next()
	for {
		t := p.peek()
		if t.kind != tPunct || !contains(ops, t.text) {
			return x
		}
		p.take()
		y := next()
		p.wantInt(t, x)
		p.wantInt(t, y)
		x = &binExpr{op: t.text, l: x, r: y}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (p *parser) parseBitOr() expr  { return p.binLevel([]string{"|"}, p.parseBitXor) }
func (p *parser) parseBitXor() expr { return p.binLevel([]string{"^"}, p.parseBitAnd) }
func (p *parser) parseBitAnd() expr { return p.binLevel([]string{"&"}, p.parseShift) }
func (p *parser) parseShift() expr  { return p.binLevel([]string{"<<", ">>"}, p.parseAdd) }
func (p *parser) parseAdd() expr    { return p.binLevel([]string{"+", "-"}, p.parseMul) }
func (p *parser) parseMul() expr    { return p.binLevel([]string{"*", "\\", "%"}, p.parseUnary) }

func (p *parser) parseUnary() expr {
	t := p.peek()
	if t.kind == tPunct && (t.text == "-" || t.text == "~") {
		p.take()
		x := p.parseUnary()
		p.wantInt(t, x)
		return &unaryExpr{op: t.text, x: x}
	}
	return p.parsePrimary()
}

var intReaders = map[string]readExpr{
	"uint8": {size: 1}, "uint16": {size: 2}, "uint32": {size: 4},
	"int8": {size: 1, signed: true}, "int16": {size: 2, signed: true}, "int32": {size: 4, signed: true},
	"uint8be": {size: 1, be: true}, "uint16be": {size: 2, be: true}, "uint32be": {size: 4, be: true},
	"int8be": {size: 1, signed: true, be: true}, "int16be": {size: 2, signed: true, be: true}, "int32be": {size: 4, signed: true, be: true},
}

func (p *parser) parsePrimary() expr {
	t := p.take()
	switch t.kind {
	case tInt:
		if p.is(tKeyword, "of") {
			return p.parseOf(t, &intLit{v: t.val})
		}
		if p.is(tPunct, "%") {
			p.fail(p.peek(), "percentages in \"of\" expressions are not supported")
		}
		return &intLit{v: t.val}
	case tText:
		p.fail(t, "text values are only meaningful with module fields, which are not supported")
	case tKeyword:
		switch t.text {
		case "true", "false":
			return &boolLit{v: t.text == "true"}
		case "filesize":
			return &filesizeExpr{}
		case "any", "all", "none":
			if !p.is(tKeyword, "of") {
				p.fail(p.peek(), "expected \"of\" after %s", t.text)
			}
			return p.parseOf(t, nil)
		case "entrypoint":
			p.fail(t, "entrypoint is not supported (it needs the pe or elf module)")
		case "for":
			p.fail(t, "for expressions are not supported")
		case "them":
			p.fail(t, "\"them\" is only valid after \"of\"")
		}
		p.fail(t, "unexpected %s", describe(t))
	case tIdent:
		if rd, ok := intReaders[t.text]; ok {
			p.expect(tPunct, "(")
			off := p.parseExpr()
			p.wantInt(t, off)
			p.expect(tPunct, ")")
			rd := rd
			rd.off = off
			return &rd
		}
		if p.is(tPunct, ".") {
			p.fail(t, "%s.… is a module field; modules (pe, elf, math, hash, …) are not supported", t.text)
		}
		if p.is(tPunct, "(") {
			p.fail(t, "unknown function %s", t.text)
		}
		p.fail(t, "unknown identifier %s (references to other rules and external variables are not supported)", t.text)
	case tPunct:
		if t.text == "(" {
			x := p.parseExpr()
			p.expect(tPunct, ")")
			if p.is(tKeyword, "of") {
				return p.parseOf(t, x)
			}
			return x
		}
	case tStringID:
		idx := p.stringRef(t)
		switch {
		case p.is(tKeyword, "at"):
			at := p.take()
			x := p.parseUnary()
			p.wantInt(at, x)
			return &strAt{idx: idx, at: x}
		case p.is(tKeyword, "in"):
			p.take()
			lo, hi := p.parseRange()
			return &strIn{idx: idx, lo: lo, hi: hi}
		}
		return &strRef{idx: idx}
	case tCount:
		idx := p.stringRef(t)
		if p.is(tKeyword, "in") {
			p.fail(p.peek(), "#%s in (range) is not supported", strings.TrimPrefix(t.text, "$"))
		}
		return &strCount{idx: idx}
	case tOffset, tLength:
		idx := p.stringRef(t)
		var i expr = &intLit{v: 1}
		if p.is(tPunct, "[") {
			b := p.take()
			i = p.parseExpr()
			p.wantInt(b, i)
			p.expect(tPunct, "]")
		}
		return &strPos{idx: idx, i: i, length: t.kind == tLength}
	}
	p.fail(t, "expected an expression, found %s", describe(t))
	return nil
}

func (p *parser) parseRange() (expr, expr) {
	open := p.expect(tPunct, "(")
	lo := p.parseExpr()
	p.expect(tPunct, "..")
	hi := p.parseExpr()
	p.expect(tPunct, ")")
	p.wantInt(open, lo)
	p.wantInt(open, hi)
	return lo, hi
}

func (p *parser) stringRef(t token) int {
	name := t.text
	if name == "$" || strings.HasSuffix(name, "*") {
		p.fail(t, "%s is only valid inside \"of\" or \"for\"", name)
	}
	idx, ok := p.byName[name]
	if !ok {
		p.fail(t, "undefined string %s", name)
	}
	p.used[idx] = true
	return idx
}

func (p *parser) parseOf(q token, n expr) expr {
	ofTok := p.expect(tKeyword, "of")
	o := &ofExpr{n: n}
	switch q.text {
	case "any":
		o.quant = qAny
	case "all":
		o.quant = qAll
	case "none":
		o.quant = qNone
	default:
		o.quant = qN
		p.wantInt(q, n)
	}
	if p.is(tKeyword, "them") {
		p.take()
		for i := range p.strs {
			o.set = append(o.set, i)
			p.used[i] = true
		}
		if len(p.strs) == 0 {
			p.fail(ofTok, "\"them\" with no strings defined")
		}
	} else {
		p.expect(tPunct, "(")
		seen := map[int]bool{}
		for {
			t := p.take()
			if t.kind != tStringID {
				if t.kind == tIdent {
					p.fail(t, "sets of rules are not supported; only strings can follow \"of\"")
				}
				p.fail(t, "expected a string name, found %s", describe(t))
			}
			matched := 0
			if strings.HasSuffix(t.text, "*") {
				prefix := strings.TrimSuffix(t.text, "*")
				for i, s := range p.strs {
					if strings.HasPrefix(s.name, prefix) {
						matched++
						if !seen[i] {
							seen[i] = true
							o.set = append(o.set, i)
						}
						p.used[i] = true
					}
				}
				if matched == 0 {
					p.fail(t, "%s matches no string", t.text)
				}
			} else {
				idx := p.stringRef(t)
				if !seen[idx] {
					seen[idx] = true
					o.set = append(o.set, idx)
				}
			}
			if p.is(tPunct, ",") {
				p.take()
				continue
			}
			p.expect(tPunct, ")")
			break
		}
	}
	if p.is(tKeyword, "in") || p.is(tKeyword, "at") {
		p.fail(p.peek(), "\"of ... %s\" is not supported", p.peek().text)
	}
	if lit, ok := n.(*intLit); ok && o.quant == qN && lit.v > int64(len(o.set)) {
		p.fail(q, "%d of a set of %d strings can never be true", lit.v, len(o.set))
	}
	return o
}
