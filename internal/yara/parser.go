package yara

import (
	"crypto/sha256"
	"fmt"
	"regexp"
	"slices"
	"sort"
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
	// Source is the rule's text, so a file of many rules can be stored
	// and edited one rule at a time. A rule that depends on imports, on
	// other rules or on global rules has those in front of it, which
	// makes every Source complete.
	Source string
	Line   int

	// Private rules are never reported, only used by other rules. When a
	// Global rule does not match, no other rule of its text does.
	Private, Global bool

	strs  []*stringDef
	cond  expr
	slots int      // loop variables
	uses  []*Rule  // the rules its condition refers to
	mods  []string // the modules its condition uses
	text  string   // the rule alone; Source has what it depends on as well
	off   int
	level int
	key   string // identifies the rule together with the rules it uses
}

// ReadsFile reports whether the rule, or one it depends on, uses a module
// that reads a file's headers, which a process in memory does not have.
func (r *Rule) ReadsFile() bool {
	for _, m := range r.mods {
		if m == "pe" || m == "elf" {
			return true
		}
	}
	for _, u := range r.uses {
		if u.ReadsFile() {
			return true
		}
	}
	return false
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
	// Rules are the rules that are reported when they match.
	Rules []*Rule
	all   []*Rule // with the private ones, in the order of the source
}

// Only returns a ruleset that reports just the named rule; the others
// remain for it to depend on. It is nil when there is no such rule.
func (rs *Ruleset) Only(name string) *Ruleset {
	for _, r := range rs.Rules {
		if r.Name == name {
			return &Ruleset{Rules: []*Rule{r}, all: rs.all}
		}
	}
	return nil
}

// ReadsFile reports whether any of the rules needs a file; see Rule.
func (rs *Ruleset) ReadsFile() bool {
	for _, r := range rs.all {
		if r.ReadsFile() {
			return true
		}
	}
	return false
}

// Unused lists the private rules that no other rule depends on, which are
// therefore in no rule's Source.
func (rs *Ruleset) Unused() []string {
	used := map[*Rule]bool{}
	for _, r := range rs.all {
		for _, u := range r.uses {
			used[u] = true
		}
	}
	var out []string
	for _, r := range rs.all {
		if r.Private && !r.Global && !used[r] {
			out = append(out, r.Name)
		}
	}
	return out
}

const (
	// maxUses is how many rules one rule may depend on, and maxAdded how
	// much text all the copies of depended-on rules may add up to.
	maxUses  = 100
	maxAdded = 32 << 20
	// maxDepth bounds nesting, and with it the depth of the recursion.
	maxDepth = 200
	// maxChain is how many operators one expression without parentheses
	// may have.
	maxChain = 5000
)

// Parse compiles every rule in src. A rule with an error is left out and
// the error reported; the others are still returned, so an import can say
// exactly which rules of a file were refused and why. Rules that depend on
// a refused rule are refused too, and so is every rule when a global one
// is: without it they would match more than their author meant.
func Parse(src string) (*Ruleset, []*Error) {
	p := &parser{lx: newLexer(src), src: src, rules: map[string]*Rule{}, imports: map[string]bool{}}
	rs := &Ruleset{}
	var errs []*Error
	names := map[string]bool{}
	badGlobal := ""
	for {
		r, err, done := p.parseTopLevel()
		if err != nil {
			errs = append(errs, err)
			if p.global && badGlobal == "" {
				if badGlobal = err.Rule; badGlobal == "" {
					badGlobal = fmt.Sprintf("on line %d", err.Line)
				}
			}
			if err.Rule != "" && p.rules[err.Rule] == nil {
				p.rules[err.Rule] = &Rule{Name: err.Rule} // refused: no condition
			}
			if !p.resync() {
				break
			}
			continue
		}
		if done {
			break
		}
		if r == nil {
			continue // an import
		}
		if names[r.Name] {
			errs = append(errs, &Error{Line: r.Line, Col: 1, Rule: r.Name, Msg: "duplicate rule name " + r.Name})
			if r.Global {
				badGlobal = r.Name
			}
			continue
		}
		names[r.Name] = true
		p.rules[r.Name] = r
		rs.all = append(rs.all, r)
	}
	if badGlobal != "" {
		for _, r := range rs.all {
			errs = append(errs, &Error{Line: r.Line, Col: 1, Rule: r.Name,
				Msg: "the global rule " + badGlobal + " was refused, and it applies to every rule in this text"})
		}
		return &Ruleset{}, errs
	}
	return rs, append(errs, rs.complete()...)
}

// complete works out what each rule depends on and writes its Source.
func (rs *Ruleset) complete() (errs []*Error) {
	var globals, kept []*Rule
	for _, r := range rs.all {
		if r.Global {
			globals = append(globals, r)
		}
	}
	added := 0
	for _, r := range rs.all {
		// alone is what decides the rule's own outcome, closure what has
		// to travel with it: the global rules too.
		alone := needs([]*Rule{r})
		closure := needs(append([]*Rule{r}, globals...))
		h := sha256.New()
		for _, u := range alone {
			fmt.Fprintf(h, "%d %s", len(u.text), u.text)
		}
		r.key = string(h.Sum(nil))
		for _, str := range r.strs {
			if str.xor || str.base64 || str.base64wide {
				r.level = max(r.level, 2)
			}
		}
		if len(closure) > 1 || r.Private || r.Global {
			r.level = max(r.level, 3)
		}
		for _, u := range closure {
			r.level = max(r.level, u.level)
		}
		if len(closure) > maxUses+1 {
			errs = append(errs, &Error{Line: r.Line, Col: 1, Rule: r.Name,
				Msg: fmt.Sprintf("depends on %d other rules; at most %d are allowed", len(closure)-1, maxUses)})
			continue
		}
		var parts []string
		seen := map[string]bool{}
		for _, u := range closure {
			for _, m := range u.mods {
				if !seen[m] {
					seen[m] = true
					parts = append(parts, fmt.Sprintf("import %q", m))
				}
			}
		}
		for _, u := range closure {
			parts = append(parts, u.text)
			if u != r {
				added += len(u.text)
			}
		}
		if added > maxAdded {
			errs = append(errs, &Error{Line: r.Line, Col: 1, Rule: r.Name,
				Msg: "the rules in this text depend on each other too much to be stored one by one; split the text up"})
			continue
		}
		r.Source = strings.Join(parts, "\n\n")
		kept = append(kept, r)
	}
	for _, r := range kept {
		if !r.Private {
			rs.Rules = append(rs.Rules, r)
		}
	}
	return errs
}

// needs returns the rules and everything they refer to, in the order of
// the source.
func needs(rules []*Rule) []*Rule {
	seen := map[*Rule]bool{}
	var out []*Rule
	var add func(*Rule)
	add = func(r *Rule) {
		if seen[r] {
			return
		}
		seen[r] = true
		out = append(out, r)
		for _, u := range r.uses {
			add(u)
		}
	}
	for _, r := range rules {
		add(r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].off < out[j].off })
	return out
}

// Compile is Parse for callers that want all or nothing: the first error,
// if there is one.
func Compile(src string) (*Ruleset, error) {
	rs, errs := Parse(src)
	if len(errs) > 0 {
		return nil, errs[0]
	}
	if len(rs.Rules) == 0 {
		if len(rs.all) > 0 {
			return nil, &Error{Line: rs.all[0].Line, Col: 1, Msg: "every rule here is private, so none would ever be reported"}
		}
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

	rules   map[string]*Rule // defined so far; without a condition if refused
	imports map[string]bool
	sets    []string // prefixes used in sets of rules so far
	cur     *Rule
	start   int  // of the rule being read, modifiers included
	global  bool // the rule being read is global
	private bool
	depth   int
	vars    []loopVar
	inFor   bool // reading a loop's number, where "of" belongs to the loop
	inSet   bool // inside "for ... of", where $ stands for a string
}

// loopVar is a loop variable in scope.
type loopVar struct {
	name string
	x    *varExpr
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
	case tFloat:
		return fmt.Sprintf("number %g", t.fval)
	case tCount, tOffset, tLength:
		return fmt.Sprintf("%q", map[tokKind]string{tCount: "#", tOffset: "@", tLength: "!"}[t.kind]+t.text[1:])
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
	p.rule, p.global, p.private = "", false, false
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
		mod := p.expect(tText, "")
		name := string(mod.str)
		if modules[name] == nil {
			p.fail(t, "import %q: this module is not supported; the ones that are: %s", name, strings.Join(ModuleNames(), ", "))
		}
		p.imports[name] = true
		return nil, nil, false
	case t.kind == tKeyword && t.text == "include":
		p.fail(t, "include is not supported: paste the included rules instead")
	case t.kind == tKeyword && (t.text == "rule" || t.text == "private" || t.text == "global"):
		p.start = t.off
		for p.is(tKeyword, "private") || p.is(tKeyword, "global") {
			if p.take().text == "global" {
				p.global = true
			} else {
				p.private = true
			}
		}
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
	for _, prefix := range p.sets {
		if strings.HasPrefix(name.text, prefix) {
			p.fail(name, "%s* above stands for the rules defined before it, and would not include this one; define %s earlier or rename it", prefix, name.text)
		}
	}
	r := &Rule{Name: name.text, Line: start.line, Private: p.private, Global: p.global, off: p.start, level: 1}
	p.cur, p.depth, p.vars, p.inSet, p.inFor = r, 0, nil, false, false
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
	p.wantBool(condTok, r.cond)
	end := p.expect(tPunct, "}")
	for i, s := range p.strs {
		if !p.used[i] {
			p.fail(token{line: s.line, col: s.col}, "string %s is not used in the condition", s.name)
		}
	}
	r.strs = p.strs
	r.text = p.src[p.start:end.end]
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
	first := p.expect(tInt, "")
	last := first
	if p.is(tPunct, "-") {
		p.take()
		last = p.expect(tInt, "")
	}
	p.expect(tPunct, ")")
	sd.xorMin, sd.xorMax = p.xorKey(first), p.xorKey(last)
	if sd.xorMin > sd.xorMax {
		p.fail(first, "the xor range starts above its end")
	}
}

func (p *parser) xorKey(t token) byte {
	if t.val < 0 || t.val > 255 {
		p.fail(t, "an xor key is a byte, 0 to 255; found %d", t.val)
		return 0
	}
	return byte(t.val)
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

// needs3 marks the rule as using something engines before level 3 refuse.
func (p *parser) needs3() { p.needs(3) }

func (p *parser) needs(level int) { p.cur.level = max(p.cur.level, level) }

// deeper guards the recursive descent against nesting that would exhaust
// the stack, here or when the condition is evaluated.
func (p *parser) deeper() func() {
	if p.depth++; p.depth > maxDepth {
		p.fail(p.peek(), "the condition is nested more than %d levels deep", maxDepth)
	}
	return func() { p.depth-- }
}

func (p *parser) parseExpr() expr {
	return p.logicLevel("or", func() expr { return p.logicLevel("and", p.parseNot) })
}

func (p *parser) logicLevel(op string, next func() expr) expr {
	x := next()
	if !p.is(tKeyword, op) {
		return x
	}
	l := &logicExpr{or: op == "or", list: []expr{x}}
	for p.is(tKeyword, op) {
		t := p.take()
		p.wantBool(t, l.list[len(l.list)-1])
		l.list = append(l.list, next())
		p.wantBool(t, l.list[len(l.list)-1])
	}
	return l
}

func (p *parser) parseNot() expr {
	defer p.deeper()()
	if p.is(tKeyword, "not") {
		t := p.take()
		x := p.parseNot()
		p.wantBool(t, x)
		return &notExpr{x: x}
	}
	if p.is(tKeyword, "defined") {
		t := p.take()
		p.needs3()
		x := p.parseNot()
		p.wantBool(t, x)
		return &definedExpr{x: x}
	}
	return p.parseCmp()
}

// wantBool accepts booleans, numbers and texts, as YARA does: zero and the
// empty text are false.
func (p *parser) wantBool(t token, x expr) {
	switch x.kind() {
	case kBool, kInt, kFloat, kText:
		return
	}
	p.fail(t, "expected a condition, found %s", x.kind())
}

func (p *parser) wantInt(t token, x expr) {
	switch x.kind() {
	case kInt:
		return
	case kFloat:
		p.fail(t, "%s needs whole numbers", describe(t))
	}
	p.fail(t, "%s needs a number on both sides", describe(t))
}

func isNumber(x expr) bool { return x.kind() == kInt || x.kind() == kFloat }

var cmpOps = map[string]bool{"==": true, "!=": true, "<": true, "<=": true, ">": true, ">=": true}

func (p *parser) parseCmp() expr {
	x := p.parseBitOr()
	t := p.peek()
	if t.kind == tPunct && cmpOps[t.text] {
		p.take()
		y := p.parseBitOr()
		switch {
		case isNumber(x) && isNumber(y):
		case x.kind() == kText && y.kind() == kText:
			p.needs3()
		case x.kind() == kBool && y.kind() == kBool && (t.text == "==" || t.text == "!="):
		case t.text == "==" || t.text == "!=" || x.kind() == kText || y.kind() == kText:
			p.fail(t, "%s compares %s with %s", t.text, x.kind(), y.kind())
		default:
			p.wantInt(t, x)
			p.wantInt(t, y)
		}
		return &cmpExpr{op: t.text, l: x, r: y}
	}
	op, known := textOps[t.text]
	if t.kind == tKeyword && (known || t.text == "matches") {
		p.take()
		if x.kind() != kText {
			p.fail(t, "%s works on text values, not on %s; to look for text in the file, define a string", t.text, x.kind())
		}
		p.needs3()
		r := p.peek()
		y := p.parseBitOr()
		if want := map[bool]exprKind{true: kText, false: kRegex}[known]; y.kind() != want {
			p.fail(r, "%s needs %s after it", t.text, want)
		}
		return &textExpr{op: op, l: x, r: y}
	}
	return x
}

func (p *parser) binLevel(ops []string, next func() expr) expr {
	x := next()
	for n := 0; ; n++ {
		t := p.peek()
		if t.kind != tPunct || !contains(ops, t.text) {
			return x
		}
		if n == maxChain {
			p.fail(t, "more than %d operators in one expression", maxChain)
		}
		p.take()
		if t.text == "%" && p.is(tKeyword, "of") {
			p.fail(t, "percentages in \"of\" expressions are not supported")
		}
		y := next()
		k := kInt
		if strings.Contains("+-*\\", t.text) && isNumber(x) && isNumber(y) {
			if x.kind() == kFloat || y.kind() == kFloat {
				k = kFloat
			}
		} else {
			p.wantInt(t, x)
			p.wantInt(t, y)
		}
		x = &binExpr{op: t.text, l: x, r: y, k: k}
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
	defer p.deeper()()
	t := p.peek()
	if t.kind == tPunct && (t.text == "-" || t.text == "~") {
		p.take()
		x := p.parseUnary()
		if t.text == "~" || x.kind() != kFloat {
			p.wantInt(t, x)
		}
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
		if p.is(tKeyword, "of") && !p.inFor {
			return p.parseOf(t, quantifier{n: &intLit{v: t.val}})
		}
		return &intLit{v: t.val}
	case tFloat:
		p.needs3()
		return &floatLit{v: t.fval}
	case tText:
		p.needs3()
		return &textLit{v: string(t.str)}
	case tRegex:
		p.needs3()
		re, err := compileRegex(t.text, strings.Contains(t.flag, "i"), strings.Contains(t.flag, "s"))
		if err != nil {
			p.fail(t, "regular expression: %s", err.Error())
		}
		return &regexLit{re: re}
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
			return p.parseOf(t, namedQuantifiers[t.text])
		case "entrypoint":
			p.fail(t, "entrypoint is not supported; use pe.entry_point or elf.entry_point")
		case "for":
			return p.parseFor()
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
		return p.parseIdent(t)
	case tPunct:
		if t.text == "(" {
			inFor := p.inFor
			p.inFor = false
			x := p.parseExpr()
			p.expect(tPunct, ")")
			if p.inFor = inFor; p.is(tKeyword, "of") && !inFor {
				p.wantInt(t, x)
				p.needs3() // it can be 0, which older engines read as "any number"
				return p.parseOf(t, quantifier{n: x})
			}
			return x
		}
	case tStringID:
		idx := p.stringRef(t)
		switch {
		case p.is(tKeyword, "at"):
			at := p.take()
			x := p.parseBitOr()
			p.wantInt(at, x)
			if _, ok := x.(*binExpr); ok {
				p.needs3()
			}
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

var namedQuantifiers = map[string]quantifier{"any": {q: qAny}, "all": {q: qAll}, "none": {q: qNone}}

// parseIdent reads what starts with a name that is not a keyword: a loop
// variable, a module, or another rule.
func (p *parser) parseIdent(t token) expr {
	for i := len(p.vars) - 1; i >= 0; i-- {
		if p.vars[i].name == t.text {
			return p.parseAccess(t.text, p.vars[i].x)
		}
	}
	if mod := modules[t.text]; mod != nil && (p.is(tPunct, ".") || p.rules[t.text] == nil) {
		if !p.imports[t.text] {
			p.fail(t, "the %s module is used without import \"%s\" above the rule", t.text, t.text)
		}
		p.needs3()
		if !slices.Contains(p.cur.mods, t.text) {
			p.cur.mods = append(p.cur.mods, t.text)
		}
		if !p.is(tPunct, ".") {
			p.fail(t, "%s is a module; expected one of its fields", t.text)
		}
		return p.parseAccess(t.text, &modRoot{name: t.text, t: mod})
	}
	if p.is(tPunct, ".") {
		p.fail(t, "%s is not a module this engine supports; the ones that are: %s", t.text, strings.Join(ModuleNames(), ", "))
	}
	if p.is(tPunct, "(") {
		p.fail(t, "unknown function %s", t.text)
	}
	return &ruleRef{r: p.useRule(t, t.text)}
}

// useRule notes that the condition depends on another rule.
func (p *parser) useRule(t token, name string) *Rule {
	r := p.rules[name]
	switch {
	case r == nil:
		p.fail(t, "unknown identifier %s: a condition can use rules defined above it in the same text; external variables are not supported", name)
	case r.cond == nil:
		p.fail(t, "it uses the rule %s, which was refused", name)
	}
	p.needs3()
	if !slices.Contains(p.cur.uses, r) {
		p.cur.uses = append(p.cur.uses, r)
	}
	return r
}

// parseAccess reads the fields, indexes and calls that follow a module or
// a loop variable.
func (p *parser) parseAccess(path string, x expr) expr {
	for n := 0; ; n++ {
		t := p.peek()
		if t.kind != tPunct || (t.text != "." && t.text != "[" && t.text != "(") {
			break
		}
		typ := typeOf(x)
		if typ == nil {
			p.fail(t, "%s is %s and has no fields", path, x.kind())
		}
		p.take()
		switch t.text {
		case ".":
			// Fields can have the name of a keyword.
			f := p.take()
			if f.kind != tIdent && f.kind != tKeyword {
				p.fail(f, "expected a field of %s, found %s", path, describe(f))
			}
			if typ.k != kStruct {
				p.fail(f, "%s is %s and has no field %s", path, typ.k, f.text)
			}
			ft := typ.fields[f.text]
			if ft == nil {
				if slices.Contains(typ.missing, f.text) {
					p.fail(f, "%s.%s is not supported", path, f.text)
				}
				p.fail(f, "%s has no field %s", path, f.text)
			}
			if slices.Contains(typ.level4, f.text) {
				p.needs(4)
			}
			path += "." + f.text
			if ft.konst != nil {
				x = &intLit{v: *ft.konst}
			} else {
				x = &fieldExpr{x: x, name: f.text, t: ft}
			}
		case "[":
			i := p.parseExpr()
			p.expect(tPunct, "]")
			switch {
			case typ.k == kArray && i.kind() == kInt:
				x = &indexExpr{x: x, i: i, t: typ.elem}
			case typ.k == kDict && i.kind() == kText:
				x = &indexExpr{x: x, i: i, t: tString}
			case typ.k == kArray:
				p.fail(t, "%s is an array and needs a number between the brackets", path)
			case typ.k == kDict:
				p.fail(t, "%s is a dictionary and needs a text between the brackets", path)
			default:
				p.fail(t, "%s is %s and has no elements", path, typ.k)
			}
			path += "[…]"
		case "(":
			if typ.k != kFunc {
				p.fail(t, "%s is not a function", path)
			}
			var args []expr
			for !p.is(tPunct, ")") {
				args = append(args, p.parseExpr())
				if len(args) > 3 || !p.is(tPunct, ",") {
					break
				}
				p.take()
			}
			p.expect(tPunct, ")")
			f, err := typ.pick(args)
			if err != nil {
				p.fail(t, "%s %s", path, err.Error())
			}
			if slices.Contains(typ.level4, f.args) {
				p.needs(4)
			}
			x = &callExpr{x: x, f: f, args: args}
		}
	}
	if x.kind() == kFunc {
		p.fail(p.peek(), "%s is a function and needs ( ) after it", path)
	}
	return x
}

func (p *parser) parseRange() (expr, expr) {
	open := p.expect(tPunct, "(")
	lo := p.parseExpr()
	p.expect(tPunct, "..")
	return lo, p.rangeEnd(open, lo)
}

func (p *parser) rangeEnd(open token, lo expr) expr {
	hi := p.parseExpr()
	p.expect(tPunct, ")")
	p.wantInt(open, lo)
	p.wantInt(open, hi)
	return hi
}

// stringRef resolves a string's name; -1 is the string that the loop
// around it is at.
func (p *parser) stringRef(t token) int {
	name := t.text
	if name == "$" && p.inSet {
		return -1
	}
	if name == "$" || strings.HasSuffix(name, "*") {
		if t.kind != tStringID {
			p.fail(t, "%s needs a string name after it, except inside \"for ... of\"", describe(t))
		}
		p.fail(t, "%s is only valid inside \"of\" or \"for\"", name)
	}
	idx, ok := p.byName[name]
	if !ok {
		p.fail(t, "undefined string %s", name)
	}
	p.used[idx] = true
	return idx
}

func (p *parser) parseOf(q token, n quantifier) expr {
	ofTok := p.expect(tKeyword, "of")
	o := &ofExpr{quantifier: n}
	o.set, o.rules = p.parseSet(ofTok, true)
	if p.is(tKeyword, "in") || p.is(tKeyword, "at") {
		p.fail(p.peek(), "\"of ... %s\" is not supported", p.peek().text)
	}
	if lit, ok := n.n.(*intLit); ok && n.q == qN {
		size, what := len(o.set), "strings"
		if o.rules != nil {
			size, what = len(o.rules), "rules"
		}
		if lit.v > int64(size) {
			p.fail(q, "%d of a set of %d %s can never be true", lit.v, size, what)
		}
		if lit.v == 0 {
			p.needs3() // none, which older engines read as "any number"
		}
	}
	return o
}

// parseSet reads what follows "of": them, or names and prefixes in
// parentheses, of strings or (when allowed) of rules.
func (p *parser) parseSet(ofTok token, rulesToo bool) (set []int, rules []*ruleRef) {
	if p.is(tKeyword, "them") {
		p.take()
		for i := range p.strs {
			set = append(set, i)
			p.used[i] = true
		}
		if len(p.strs) == 0 {
			p.fail(ofTok, "\"them\" with no strings defined")
		}
		return set, nil
	}
	p.expect(tPunct, "(")
	seen := map[int]bool{}
	for {
		t := p.take()
		switch {
		case t.kind == tIdent && !rulesToo:
			p.fail(t, "\"for ... of\" goes over strings, not over rules")
		case t.kind == tIdent && set == nil:
			rules = append(rules, p.ruleItem(t)...)
		case t.kind != tStringID || rules != nil:
			p.fail(t, "expected a string name, found %s", describe(t))
		case strings.HasSuffix(t.text, "*"):
			prefix := strings.TrimSuffix(t.text, "*")
			matched := false
			for i, s := range p.strs {
				if strings.HasPrefix(s.name, prefix) {
					matched = true
					if !seen[i] {
						seen[i] = true
						set = append(set, i)
					}
					p.used[i] = true
				}
			}
			if !matched {
				p.fail(t, "%s matches no string", t.text)
			}
		default:
			if t.text == "$" {
				p.fail(t, "$ is only valid inside \"of\" or \"for\"")
			}
			if idx := p.stringRef(t); !seen[idx] {
				seen[idx] = true
				set = append(set, idx)
			}
		}
		if p.is(tPunct, ",") {
			p.take()
			continue
		}
		p.expect(tPunct, ")")
		return set, rules
	}
}

// ruleItem is one rule of a set, or all whose names start alike. Only the
// rules defined so far count, as in YARA.
func (p *parser) ruleItem(t token) (out []*ruleRef) {
	if !p.is(tPunct, "*") {
		return []*ruleRef{{r: p.useRule(t, t.text)}}
	}
	p.take()
	var names []string
	for name := range p.rules {
		if strings.HasPrefix(name, t.text) && name != p.rule {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		p.fail(t, "%s* matches no rule defined above", t.text)
	}
	sort.Strings(names)
	p.sets = append(p.sets, t.text)
	for _, name := range names {
		out = append(out, &ruleRef{r: p.useRule(t, name)})
	}
	return out
}

// parseFor reads a loop, after "for".
func (p *parser) parseFor() expr {
	p.needs3()
	e := &forExpr{}
	q := p.peek()
	if named, ok := namedQuantifiers[q.text]; ok && q.kind == tKeyword {
		p.take()
		e.quantifier = named
	} else {
		p.inFor = true
		e.n = p.parseBitOr()
		p.inFor = false
		p.wantInt(q, e.n)
	}
	vars, inSet := p.vars, p.inSet
	if p.is(tKeyword, "of") {
		of := p.take()
		if p.inSet {
			p.fail(of, "a \"for ... of\" loop inside another one is not allowed")
		}
		e.set, _ = p.parseSet(of, false)
		p.inSet = true
	} else {
		p.parseIterator(e)
	}
	p.expect(tPunct, ":")
	open := p.expect(tPunct, "(")
	e.body = p.parseExpr()
	p.wantBool(open, e.body)
	p.expect(tPunct, ")")
	p.vars, p.inSet = vars, inSet
	return e
}

// parseIterator reads the variables of a loop and what they go over.
func (p *parser) parseIterator(e *forExpr) {
	var names []token
	for {
		t := p.take()
		if t.kind != tIdent {
			p.fail(t, "expected a variable name or \"of\", found %s", describe(t))
		}
		for _, v := range p.vars {
			if v.name == t.text {
				p.fail(t, "the loop variable %s is already in use", t.text)
			}
		}
		if len(names) > 0 && names[0].text == t.text {
			p.fail(t, "the loop variable %s is already in use", t.text)
		}
		names = append(names, t)
		if !p.is(tPunct, ",") || len(names) == 2 {
			break
		}
		p.take()
	}
	p.expect(tKeyword, "in")
	e.slot = p.cur.slots
	kinds := []*varExpr{{k: kInt}}
	if p.is(tPunct, "(") {
		open := p.take()
		first := p.parseExpr()
		if p.is(tPunct, "..") {
			p.take()
			e.lo, e.hi = first, p.rangeEnd(open, first)
		} else {
			e.list = []expr{first}
			for p.is(tPunct, ",") {
				p.take()
				e.list = append(e.list, p.parseExpr())
			}
			p.expect(tPunct, ")")
			kinds[0].k = first.kind()
			for _, x := range e.list {
				if x.kind() != first.kind() || (x.kind() != kInt && x.kind() != kText) {
					p.fail(open, "a list to loop over must be all whole numbers or all texts")
				}
			}
		}
	} else {
		t := p.peek()
		e.over = p.parsePrimary()
		typ := typeOf(e.over)
		switch {
		case typ != nil && typ.k == kArray:
			kinds[0].k, kinds[0].t = typ.elem.k, typ.elem
		case typ != nil && typ.k == kDict:
			kinds = []*varExpr{{k: kText}, {k: kText}}
		default:
			p.fail(t, "expected a range, a list, or an array or dictionary of a module")
		}
	}
	if len(names) != len(kinds) {
		p.fail(names[0], "this loop needs %d variable(s), found %d", len(kinds), len(names))
	}
	for i, v := range kinds {
		v.slot = p.cur.slots
		p.cur.slots++
		p.vars = append(p.vars, loopVar{names[i].text, v})
	}
}
