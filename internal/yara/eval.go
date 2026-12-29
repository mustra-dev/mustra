package yara

import (
	"encoding/binary"
	"math"
	"regexp"
	"sort"
	"strings"
)

type exprKind int

const (
	kBool exprKind = iota
	kInt
	kFloat
	kText
	kRegex
	kStruct
	kArray
	kDict
	kFunc
)

func (k exprKind) String() string {
	return [...]string{"a boolean", "a number", "a number", "a text", "a regular expression", "a structure", "an array", "a dictionary", "a function"}[k]
}

// val is a condition value. def false is YARA's "undefined": reading
// past the end of the data, or the tenth match of a string found twice.
type val struct {
	i   int64
	f   float64
	s   string
	obj any // structVal, arrayVal, dictVal or *regexp.Regexp
	def bool
}

func intVal(i int64) val     { return val{i: i, def: true} }
func floatVal(f float64) val { return val{f: f, def: true} }
func textVal(s string) val   { return val{s: s, def: true} }

func boolVal(b bool) val { return intVal(b2i(b)) }

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

var undef = val{}

// truth is a value used as a condition: undefined counts as false, and a
// number or a text as whether it is zero or empty.
func truth(v val, k exprKind) bool {
	if !v.def {
		return false
	}
	switch k {
	case kFloat:
		return v.f != 0
	case kText:
		return v.s != ""
	}
	return v.i != 0
}

// stepBudget bounds the work of one rule's condition on one file or
// process, so that a loop over a range that a hostile file controls
// cannot hold up a scan. It is well under a second of work.
const stepBudget = 20_000_000

// stopEvery is how many steps pass between looks at ScanOptions.Stop.
const stopEvery = 1 << 16

type evalCtx struct {
	b        *Buffer
	strs     []*stringDef
	matches  [][]strMatch // by string, once searched for
	searched []bool
	vars     []val
	cur      int // the string a "for ... of" loop is at
	steps    int64
	stop     func() bool
	nextLook int64
	// abort is why the condition could not be worked out. Once set, every
	// value is meaningless and loops end.
	abort string
	rule  func(*Rule) ruleState
	// self is the structure whose function is being called.
	self structVal
}

// spend takes n steps and reports whether evaluation may go on.
func (c *evalCtx) spend(n int64) bool {
	if c.abort != "" {
		return false
	}
	c.steps += n
	if c.steps > stepBudget {
		c.abort = "its condition takes too many steps here"
		return false
	}
	if c.steps >= c.nextLook {
		c.nextLook = c.steps + stopEvery
		if c.stop != nil && c.stop() {
			c.abort = ReasonStopped
			return false
		}
	}
	return true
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
func (e *intLit) eval(*evalCtx) val { return intVal(e.v) }

type floatLit struct{ v float64 }

func (e *floatLit) kind() exprKind    { return kFloat }
func (e *floatLit) eval(*evalCtx) val { return floatVal(e.v) }

type textLit struct{ v string }

func (e *textLit) kind() exprKind    { return kText }
func (e *textLit) eval(*evalCtx) val { return textVal(e.v) }

type regexLit struct{ re *regexp.Regexp }

func (e *regexLit) kind() exprKind    { return kRegex }
func (e *regexLit) eval(*evalCtx) val { return val{obj: e.re, def: true} }

type filesizeExpr struct{}

func (e *filesizeExpr) kind() exprKind { return kInt }
func (e *filesizeExpr) eval(c *evalCtx) val {
	if c.b.mem != nil {
		return undef // a process has no file size
	}
	return intVal(int64(len(c.b.data)))
}

// varExpr is a loop variable.
type varExpr struct {
	slot int
	k    exprKind
	t    *modType // for structures
}

func (e *varExpr) kind() exprKind      { return e.k }
func (e *varExpr) typ() *modType       { return e.t }
func (e *varExpr) eval(c *evalCtx) val { return c.vars[e.slot] }

// ruleRef is another rule used as a condition.
type ruleRef struct{ r *Rule }

func (e *ruleRef) kind() exprKind { return kBool }
func (e *ruleRef) eval(c *evalCtx) val {
	if !c.spend(1) {
		return undef
	}
	switch c.rule(e.r) {
	case ruleTrue:
		return boolVal(true)
	case ruleFalse:
		return boolVal(false)
	}
	if c.abort == "" {
		c.abort = "it uses the rule " + e.r.Name + ", which could not be evaluated"
	}
	return undef
}

type strRef struct{ idx int }

func (e *strRef) kind() exprKind      { return kBool }
func (e *strRef) eval(c *evalCtx) val { return boolVal(len(c.found(e.idx)) > 0) }

type strCount struct{ idx int }

func (e *strCount) kind() exprKind      { return kInt }
func (e *strCount) eval(c *evalCtx) val { return intVal(int64(len(c.found(e.idx)))) }

type strPos struct {
	idx    int
	i      expr
	length bool
}

func (e *strPos) kind() exprKind { return kInt }
func (e *strPos) eval(c *evalCtx) val {
	n := e.i.eval(c)
	found := c.found(e.idx)
	if !n.def || n.i < 1 || n.i > int64(len(found)) {
		return undef
	}
	m := found[n.i-1]
	if e.length {
		return intVal(int64(m.n))
	}
	return intVal(int64(m.off))
}

// anyIn reports whether a match starts between lo and hi. Matches are in
// order of offset, and a loop may ask this many times.
func anyIn(found []strMatch, lo, hi int64) bool {
	i := sort.Search(len(found), func(i int) bool { return int64(found[i].off) >= lo })
	return i < len(found) && int64(found[i].off) <= hi
}

type strAt struct {
	idx int
	at  expr
}

func (e *strAt) kind() exprKind { return kBool }
func (e *strAt) eval(c *evalCtx) val {
	at := e.at.eval(c)
	if !at.def || !c.spend(1) {
		return undef
	}
	return boolVal(anyIn(c.found(e.idx), at.i, at.i))
}

type strIn struct {
	idx    int
	lo, hi expr
}

func (e *strIn) kind() exprKind { return kBool }
func (e *strIn) eval(c *evalCtx) val {
	lo, hi := e.lo.eval(c), e.hi.eval(c)
	if !lo.def || !hi.def || !c.spend(1) {
		return undef
	}
	return boolVal(anyIn(c.found(e.idx), lo.i, hi.i))
}

type quant int

const (
	qN quant = iota
	qAny
	qAll
	qNone
)

// quantifier is the "any", "all", "none" or number in front of "of" and in
// "for".
type quantifier struct {
	q quant
	n expr
}

// resolve works out what is asked for: need is the least number that must
// be true. As in libyara, 0 asks for none, and an undefined number for all.
func (q quantifier) resolve(c *evalCtx) (quant, int64) {
	switch q.q {
	case qAny:
		return qN, 1
	case qAll, qNone:
		return q.q, 0
	}
	n := q.n.eval(c)
	switch {
	case !n.def:
		return qAll, 0
	case n.i == 0:
		return qNone, 0
	}
	return qN, n.i
}

type ofExpr struct {
	quantifier
	set   []int
	rules []*ruleRef // instead of set
}

func (e *ofExpr) kind() exprKind { return kBool }
func (e *ofExpr) eval(c *evalCtx) val {
	q, need := e.resolve(c)
	if !c.spend(int64(len(e.set) + 1)) {
		return undef
	}
	found, total := int64(0), int64(len(e.set)+len(e.rules))
	for _, i := range e.set {
		found += b2i(len(c.found(i)) > 0)
	}
	for _, r := range e.rules {
		found += r.eval(c).i
	}
	switch q {
	case qAll:
		return boolVal(found == total)
	case qNone:
		return boolVal(found == 0)
	}
	return boolVal(found >= need)
}

// forExpr is a loop: over the strings of a set, a range of numbers, a list
// of values, or a module's array or dictionary.
type forExpr struct {
	quantifier
	set    []int  // for ... of
	lo, hi expr   // in (lo..hi)
	list   []expr // in (a, b, c)
	over   expr   // in pe.sections
	slot   int    // of the first variable
	body   expr
}

func (e *forExpr) kind() exprKind { return kBool }
func (e *forExpr) eval(c *evalCtx) val {
	q, need := e.resolve(c)
	hits, total := int64(0), int64(0)
	// step runs the body once and reports whether the loop goes on.
	step := func() bool {
		if !c.spend(1) {
			return false
		}
		ok := truth(e.body.eval(c), e.body.kind())
		total++
		hits += b2i(ok)
		switch q {
		case qAll:
			return ok
		case qNone:
			return !ok
		}
		return hits < need
	}
	switch {
	case e.set != nil:
		for _, i := range e.set {
			c.cur = i
			if !step() {
				break
			}
		}
	case e.lo != nil:
		lo, hi := e.lo.eval(c), e.hi.eval(c)
		if lo.def && hi.def {
			for i := lo.i; i <= hi.i; i++ {
				c.vars[e.slot] = intVal(i)
				if !step() || i == math.MaxInt64 {
					break
				}
			}
		}
	case e.list != nil:
		for _, x := range e.list {
			c.vars[e.slot] = x.eval(c)
			if !step() {
				break
			}
		}
	default:
		switch o := e.over.eval(c).obj.(type) {
		case arrayVal:
			for i := range o.size() {
				c.vars[e.slot] = o.at(i)
				if !step() {
					break
				}
			}
		case dictVal:
			for _, k := range o.keys {
				c.vars[e.slot], c.vars[e.slot+1] = textVal(k), textVal(o.m[k])
				if !step() {
					break
				}
			}
		}
	}
	if c.abort != "" {
		return undef
	}
	// A loop that never ran is false whatever it asks for, "none" and
	// "all" included; that is how libyara has it.
	if total == 0 {
		return boolVal(false)
	}
	switch q {
	case qAll:
		return boolVal(hits == total)
	case qNone:
		return boolVal(hits == 0)
	}
	return boolVal(hits >= need)
}

type notExpr struct{ x expr }

func (e *notExpr) kind() exprKind { return kBool }
func (e *notExpr) eval(c *evalCtx) val {
	v := e.x.eval(c)
	if !v.def {
		return undef
	}
	return boolVal(!truth(v, e.x.kind()))
}

type definedExpr struct{ x expr }

func (e *definedExpr) kind() exprKind      { return kBool }
func (e *definedExpr) eval(c *evalCtx) val { return boolVal(e.x.eval(c).def) }

// logicExpr is a chain of "and" or of "or". Undefined operands count as
// false, so the result never is undefined.
type logicExpr struct {
	or   bool
	list []expr
}

func (e *logicExpr) kind() exprKind { return kBool }
func (e *logicExpr) eval(c *evalCtx) val {
	for _, x := range e.list {
		if !c.spend(1) {
			return undef
		}
		if truth(x.eval(c), x.kind()) == e.or {
			return boolVal(e.or)
		}
	}
	return boolVal(!e.or)
}

type cmpExpr struct {
	op   string
	l, r expr
}

func (e *cmpExpr) kind() exprKind { return kBool }
func (e *cmpExpr) eval(c *evalCtx) val {
	l, r := e.l.eval(c), e.r.eval(c)
	if !l.def || !r.def || !c.spend(1) {
		return undef
	}
	lk, rk := e.l.kind(), e.r.kind()
	switch {
	case lk == kText:
		if !c.spend(int64(min(len(l.s), len(r.s)) / 64)) {
			return undef
		}
		return ordered(e.op, l.s, r.s)
	case lk == kFloat || rk == kFloat:
		return ordered(e.op, asFloat(l, lk), asFloat(r, rk))
	case lk == kBool:
		// booleans compare by truth, not by representation
		return ordered(e.op, b2i(l.i != 0), b2i(r.i != 0))
	}
	return ordered(e.op, l.i, r.i)
}

func asFloat(v val, k exprKind) float64 {
	if k == kFloat {
		return v.f
	}
	return float64(v.i)
}

func ordered[T int64 | float64 | string](op string, l, r T) val {
	switch op {
	case "==":
		return boolVal(l == r)
	case "!=":
		return boolVal(l != r)
	case "<":
		return boolVal(l < r)
	case "<=":
		return boolVal(l <= r)
	case ">":
		return boolVal(l > r)
	}
	return boolVal(l >= r)
}

// textOps are the operators between two texts; the ones that start with i
// ignore the case of ASCII letters.
var textOps = map[string]func(a, b string) bool{
	"contains":    strings.Contains,
	"startswith":  strings.HasPrefix,
	"endswith":    strings.HasSuffix,
	"icontains":   func(a, b string) bool { return strings.Contains(foldText(a), foldText(b)) },
	"istartswith": func(a, b string) bool { return strings.HasPrefix(foldText(a), foldText(b)) },
	"iendswith":   func(a, b string) bool { return strings.HasSuffix(foldText(a), foldText(b)) },
	"iequals":     func(a, b string) bool { return foldText(a) == foldText(b) },
}

func foldText(s string) string { return string(asciiOnly([]byte(s))) }

type textExpr struct {
	op   func(a, b string) bool // nil is "matches"
	l, r expr
}

func (e *textExpr) kind() exprKind { return kBool }
func (e *textExpr) eval(c *evalCtx) val {
	l, r := e.l.eval(c), e.r.eval(c)
	if !l.def || !r.def || !c.spend(1+int64(len(l.s)+len(r.s))/16) {
		return undef
	}
	if e.op == nil {
		return boolVal(regexOf(r).MatchString(l.s))
	}
	return boolVal(e.op(l.s, r.s))
}

type binExpr struct {
	op   string
	l, r expr
	k    exprKind
}

func (e *binExpr) kind() exprKind { return e.k }
func (e *binExpr) eval(c *evalCtx) val {
	l, r := e.l.eval(c), e.r.eval(c)
	if !l.def || !r.def || !c.spend(1) {
		return undef
	}
	if e.k == kFloat {
		a, b := asFloat(l, e.l.kind()), asFloat(r, e.r.kind())
		switch e.op {
		case "+":
			return floatVal(a + b)
		case "-":
			return floatVal(a - b)
		case "*":
			return floatVal(a * b)
		}
		return floatVal(a / b)
	}
	switch e.op {
	case "+":
		return intVal(l.i + r.i)
	case "-":
		return intVal(l.i - r.i)
	case "*":
		return intVal(l.i * r.i)
	case "\\", "%":
		if r.i == 0 || (l.i == math.MinInt64 && r.i == -1) {
			return undef
		}
		if e.op == "%" {
			return intVal(l.i % r.i)
		}
		return intVal(l.i / r.i)
	case "&":
		return intVal(l.i & r.i)
	case "|":
		return intVal(l.i | r.i)
	case "^":
		return intVal(l.i ^ r.i)
	}
	switch {
	case r.i < 0:
		return undef
	case r.i > 63:
		return intVal(0)
	case e.op == "<<":
		return intVal(l.i << uint(r.i))
	}
	return intVal(l.i >> uint(r.i))
}

type unaryExpr struct {
	op string
	x  expr
}

func (e *unaryExpr) kind() exprKind { return e.x.kind() }
func (e *unaryExpr) eval(c *evalCtx) val {
	v := e.x.eval(c)
	switch {
	case !v.def:
		return undef
	case e.op == "~":
		return intVal(^v.i)
	case e.x.kind() == kFloat:
		return floatVal(-v.f)
	}
	return intVal(-v.i)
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
	if !o.def || !c.spend(1) {
		return undef
	}
	b, ok := c.b.exactly(o.i, e.size)
	if !ok {
		return undef
	}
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
		return intVal(int64(u))
	}
	switch e.size {
	case 1:
		return intVal(int64(int8(u)))
	case 2:
		return intVal(int64(int16(u)))
	}
	return intVal(int64(int32(u)))
}
