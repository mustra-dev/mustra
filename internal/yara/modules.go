package yara

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// modType describes what a module offers, so that a rule asking for
// something else is refused when it is compiled, by name. A field that
// compiled and then always was undefined would look like a rule that never
// matches.
type modType struct {
	k      exprKind
	fields map[string]*modType // of a structure
	elem   *modType            // of an array
	fns    []modFunc           // of a function, one per set of arguments
	konst  *int64
	// missing are the names YARA has here and this engine does not.
	missing []string
	// level4 are the fields, or for a function the forms, that engines
	// before level 4 refuse.
	level4 []string
}

// modFunc is one form of a function. args has a letter per argument: i for
// an integer, f for a decimal, b for a boolean, s for a text and r for a
// regular expression.
type modFunc struct {
	args string
	ret  exprKind
	call func(c *evalCtx, a []val) val
}

type structVal interface{ field(name string) val }

type arrayVal interface {
	size() int
	at(i int) val
}

type dictVal struct {
	keys []string
	m    map[string]string
}

type mapStruct map[string]val

func (m mapStruct) field(name string) val { return m[name] }

type listVal []structVal

func (l listVal) size() int    { return len(l) }
func (l listVal) at(i int) val { return val{obj: l[i], def: true} }

var (
	tInteger = &modType{k: kInt}
	tDecimal = &modType{k: kFloat}
	tString  = &modType{k: kText}
	tDict    = &modType{k: kDict}
)

func structOf(fields map[string]*modType) *modType { return &modType{k: kStruct, fields: fields} }

func arrayOf(fields map[string]*modType) *modType {
	return &modType{k: kArray, elem: structOf(fields)}
}

// method is a form of a function that belongs to a structure within a
// module, such as one element of an array.
func method(args string, f func(of structVal, a []val) val) modFunc {
	return modFunc{args, kInt, func(c *evalCtx, a []val) val {
		if c.self == nil {
			return undef
		}
		return f(c.self, a)
	}}
}

func fn(fns ...modFunc) *modType { return &modType{k: kFunc, fns: fns} }

// add gives a structure fields of one type, by names separated by spaces.
func (t *modType) add(ft *modType, names string) *modType {
	for _, n := range strings.Fields(names) {
		t.fields[n] = ft
	}
	return t
}

func (t *modType) constants(m map[string]int64) *modType {
	for n, v := range m {
		t.fields[n] = &modType{k: kInt, konst: &v}
	}
	return t
}

var modules = map[string]*modType{}

func init() {
	modules["math"] = mathModule()
	modules["hash"] = hashModule()
	modules["pe"] = peModule()
	modules["elf"] = elfModule()
}

// ModuleNames are the modules a rule may import.
func ModuleNames() []string {
	var out []string
	for n := range modules {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// modRoot is the module itself, in front of the first dot.
type modRoot struct {
	name string
	t    *modType
}

func (e *modRoot) kind() exprKind { return kStruct }
func (e *modRoot) typ() *modType  { return e.t }
func (e *modRoot) eval(c *evalCtx) val {
	switch e.name {
	case "pe":
		if p := c.peFile(); p != nil {
			return val{obj: p, def: true}
		}
	case "elf":
		if f := c.elfFile(); f != nil {
			return val{obj: f.fields, def: true}
		}
	default:
		return val{obj: mathValues, def: true}
	}
	return undef
}

var mathValues = mapStruct{"MEAN_BYTES": floatVal(127.5)}

type typed interface{ typ() *modType }

func typeOf(x expr) *modType {
	if t, ok := x.(typed); ok {
		return t.typ()
	}
	return nil
}

type fieldExpr struct {
	x    expr
	name string
	t    *modType
}

func (e *fieldExpr) kind() exprKind { return e.t.k }
func (e *fieldExpr) typ() *modType  { return e.t }
func (e *fieldExpr) eval(c *evalCtx) val {
	v := e.x.eval(c)
	if !v.def || !c.spend(1) {
		return undef
	}
	if s, ok := v.obj.(structVal); ok {
		return s.field(e.name)
	}
	return undef
}

// indexExpr is an element of an array, or of a dictionary by its key.
type indexExpr struct {
	x, i expr
	t    *modType
}

func (e *indexExpr) kind() exprKind { return e.t.k }
func (e *indexExpr) typ() *modType  { return e.t }
func (e *indexExpr) eval(c *evalCtx) val {
	x, i := e.x.eval(c), e.i.eval(c)
	if !x.def || !i.def || !c.spend(1) {
		return undef
	}
	switch o := x.obj.(type) {
	case arrayVal:
		if i.i >= 0 && i.i < int64(o.size()) {
			return o.at(int(i.i))
		}
	case dictVal:
		if s, ok := o.m[i.s]; ok {
			return textVal(s)
		}
	}
	return undef
}

type callExpr struct {
	x    expr // the function
	f    modFunc
	args []expr
}

func (e *callExpr) kind() exprKind { return e.f.ret }
func (e *callExpr) eval(c *evalCtx) val {
	var buf [3]val
	a := buf[:0]
	for _, x := range e.args {
		v := x.eval(c)
		if !v.def {
			return undef
		}
		a = append(a, v)
	}
	if !c.spend(1) {
		return undef
	}
	if f, ok := e.x.(*fieldExpr); ok {
		if _, module := f.x.(*modRoot); !module {
			c.self, _ = f.x.eval(c).obj.(structVal)
		}
	}
	return e.f.call(c, a)
}

var argLetters = map[exprKind]byte{kInt: 'i', kFloat: 'f', kBool: 'b', kText: 's', kRegex: 'r'}

var argNames = map[rune]string{'i': "integer", 'f': "decimal", 'b': "boolean", 's': "text", 'r': "regular expression"}

// pick finds the form of a function that takes args.
func (t *modType) pick(args []expr) (modFunc, error) {
	got := ""
	for _, a := range args {
		l, ok := argLetters[a.kind()]
		if !ok {
			return modFunc{}, fmt.Errorf("cannot be given %s", a.kind())
		}
		got += string(l)
	}
	var forms []string
	for _, f := range t.fns {
		if f.args == got {
			return f, nil
		}
		var names []string
		for _, l := range f.args {
			names = append(names, argNames[l])
		}
		forms = append(forms, "("+strings.Join(names, ", ")+")")
	}
	return modFunc{}, fmt.Errorf("takes %s", strings.Join(forms, " or "))
}

// --- math ------------------------------------------------------------------

// overData makes the two forms most functions of math and hash have: over
// a stretch of the file, by offset and size, and over a text.
func overData(ret exprKind, extra string, f func(data []byte, a []val) val) *modType {
	return fn(
		modFunc{"ii" + extra, ret, func(c *evalCtx, a []val) val {
			d, ok := c.span(a[0].i, a[1].i)
			if !ok {
				return undef
			}
			return f(d, a[2:])
		}},
		modFunc{"s" + extra, ret, func(c *evalCtx, a []val) val {
			if !c.spend(int64(len(a[0].s) / 16)) {
				return undef
			}
			return f([]byte(a[0].s), a[1:])
		}},
	)
}

func histogram(d []byte) *[256]int64 {
	var h [256]int64
	for _, b := range d {
		h[b]++
	}
	return &h
}

func mathModule() *modType {
	byteCount := func(ret exprKind, f func(count, total int64) val) *modType {
		over := func(b int64, d []byte) val {
			if b < 0 || b > 255 {
				return undef
			}
			return f(histogram(d)[b], int64(len(d)))
		}
		return fn(
			modFunc{"iii", ret, func(c *evalCtx, a []val) val {
				if d, ok := c.span(a[1].i, a[2].i); ok {
					return over(a[0].i, d)
				}
				return undef
			}},
			modFunc{"i", ret, func(c *evalCtx, a []val) val {
				if d, ok := c.span(0, int64(len(c.b.data))); ok && c.b.mem == nil {
					return over(a[0].i, d)
				}
				return undef
			}},
		)
	}
	mode := func(d []byte) val {
		h, best := histogram(d), 0
		for i, n := range h {
			if n > h[best] {
				best = i
			}
		}
		return intVal(int64(best))
	}
	two := func(f func(a, b uint64) uint64) *modType {
		return fn(modFunc{"ii", kInt, func(_ *evalCtx, a []val) val { return intVal(int64(f(uint64(a[0].i), uint64(a[1].i)))) }})
	}
	return structOf(map[string]*modType{
		"MEAN_BYTES": {k: kFloat},
		"in_range": fn(modFunc{"fff", kInt, func(_ *evalCtx, a []val) val {
			return boolVal(a[1].f <= a[0].f && a[0].f <= a[2].f)
		}}),
		"deviation": overData(kFloat, "f", func(d []byte, a []val) val {
			sum := 0.0
			for b, n := range histogram(d) {
				sum += math.Abs(float64(b)-a[0].f) * float64(n)
			}
			return floatVal(sum / float64(len(d)))
		}),
		"mean": overData(kFloat, "", func(d []byte, _ []val) val {
			sum := 0.0
			for b, n := range histogram(d) {
				sum += float64(b) * float64(n)
			}
			return floatVal(sum / float64(len(d)))
		}),
		"entropy": overData(kFloat, "", func(d []byte, _ []val) val {
			e := 0.0
			for _, n := range histogram(d) {
				if n > 0 {
					x := float64(n) / float64(len(d))
					e -= x * math.Log2(x)
				}
			}
			return floatVal(e)
		}),
		"serial_correlation": overData(kFloat, "", serialCorrelation),
		"monte_carlo_pi":     overData(kFloat, "", monteCarloPi),
		"min":                two(func(a, b uint64) uint64 { return min(a, b) }),
		"max":                two(func(a, b uint64) uint64 { return max(a, b) }),
		"to_number":          fn(modFunc{"b", kInt, func(_ *evalCtx, a []val) val { return boolVal(a[0].i != 0) }}),
		"abs": fn(modFunc{"i", kInt, func(_ *evalCtx, a []val) val {
			if a[0].i < 0 {
				return intVal(-a[0].i)
			}
			return a[0]
		}}),
		"count": byteCount(kInt, func(n, _ int64) val { return intVal(n) }),
		// Single precision, as libyara computes it: a rule comparing with
		// a decimal should see the same value.
		"percentage": byteCount(kFloat, func(n, total int64) val { return floatVal(float64(float32(n) / float32(total))) }),
		"mode": fn(
			modFunc{"ii", kInt, func(c *evalCtx, a []val) val {
				if d, ok := c.span(a[0].i, a[1].i); ok {
					return mode(d)
				}
				return undef
			}},
			modFunc{"", kInt, func(c *evalCtx, _ []val) val {
				if d, ok := c.span(0, int64(len(c.b.data))); ok && c.b.mem == nil {
					return mode(d)
				}
				return undef
			}},
		),
		"to_string": fn(
			modFunc{"i", kText, func(_ *evalCtx, a []val) val { return textVal(strconv.FormatInt(a[0].i, 10)) }},
			modFunc{"ii", kText, func(_ *evalCtx, a []val) val {
				switch a[1].i {
				case 10:
					return textVal(strconv.FormatInt(a[0].i, 10))
				case 8:
					return textVal(strconv.FormatUint(uint64(a[0].i), 8))
				case 16:
					return textVal(strconv.FormatUint(uint64(a[0].i), 16))
				}
				return undef
			}},
		),
	})
}

func serialCorrelation(d []byte, _ []val) val {
	var last, t1, t2, t3 float64
	for _, b := range d {
		u := float64(b)
		t1 += last * u
		t2 += u
		t3 += u * u
		last = u
	}
	if len(d) > 0 {
		t1 += last * float64(d[0])
	}
	t2 *= t2
	n := float64(len(d))
	den := n*t3 - t2
	if den == 0 {
		return floatVal(-100000)
	}
	return floatVal((n*t1 - t2) / den)
}

func monteCarloPi(d []byte, _ []val) val {
	const side = 256*256*256 - 1
	in, n := 0, len(d)/6
	if n == 0 {
		return undef
	}
	for i := range n {
		p := d[i*6:]
		x := float64(uint32(p[0])<<16 | uint32(p[1])<<8 | uint32(p[2]))
		y := float64(uint32(p[3])<<16 | uint32(p[4])<<8 | uint32(p[5]))
		if x*x+y*y <= side*side {
			in++
		}
	}
	pi := 4 * (float64(in) / float64(n))
	return floatVal(math.Abs((pi - math.Pi) / math.Pi))
}

// --- hash ------------------------------------------------------------------

func hashModule() *modType {
	digest := func(name string, ret exprKind, f func(d []byte) val) *modType {
		return fn(
			modFunc{"ii", ret, func(c *evalCtx, a []val) val {
				// The digest of a whole file is typically compared by many
				// rules, one after the other.
				key := fmt.Sprintf("%s %d %d", name, a[0].i, a[1].i)
				if v, ok := c.b.digests[key]; ok {
					return v
				}
				d, ok := c.span(a[0].i, a[1].i)
				if !ok {
					return undef
				}
				v := f(d)
				if c.b.digests == nil {
					c.b.digests = map[string]val{}
				}
				if len(c.b.digests) < 1000 {
					c.b.digests[key] = v
				}
				return v
			}},
			modFunc{"s", ret, func(c *evalCtx, a []val) val {
				if !c.spend(int64(len(a[0].s) / 16)) {
					return undef
				}
				return f([]byte(a[0].s))
			}},
		)
	}
	return structOf(map[string]*modType{
		"md5":    digest("md5", kText, func(d []byte) val { h := md5.Sum(d); return textVal(hex.EncodeToString(h[:])) }),
		"sha1":   digest("sha1", kText, func(d []byte) val { h := sha1.Sum(d); return textVal(hex.EncodeToString(h[:])) }),
		"sha256": digest("sha256", kText, func(d []byte) val { h := sha256.Sum256(d); return textVal(hex.EncodeToString(h[:])) }),
		"checksum32": digest("checksum32", kInt, func(d []byte) val {
			var sum uint32
			for _, b := range d {
				sum += uint32(b)
			}
			return intVal(int64(sum))
		}),
		"crc32": digest("crc32", kInt, func(d []byte) val { return intVal(int64(crc32.ChecksumIEEE(d))) }),
	})
}

func regexOf(v val) *regexp.Regexp { return v.obj.(*regexp.Regexp) }
