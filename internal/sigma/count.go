package sigma

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// Rules about a number of events: "| count()" in a condition, and
// event_count and value_count correlations. Both come down to a Count.

// Count says when enough events have been seen.
type Count struct {
	// Field is whose different values are counted; empty counts events.
	Field string
	// By are the fields whose values are counted apart. Endpoints are
	// always counted apart.
	By []string
	// Min is reached when that many are seen within Window.
	Min    int
	Window time.Duration
}

const (
	// MaxCount bounds what has to be remembered to see a count reached.
	MaxCount = 5000
	// MaxWindow is the longest timeframe.
	MaxWindow = 7 * 24 * time.Hour
	maxBy     = 5
	maxParts  = 20
)

// endpointFields are names Sigma rules use for the computer. mustra counts
// each endpoint on its own, so grouping by one changes nothing.
var endpointFields = map[string]bool{"ComputerName": true, "Computer": true, "Hostname": true}

func (c *Count) fields() []string {
	out := slices.Clone(c.By)
	if c.Field != "" && !contains(out, c.Field) {
		out = append(out, c.Field)
	}
	return out
}

// String says the count in words.
func (c *Count) String() string {
	what := "events"
	if c.Field != "" {
		what = "different values of " + c.Field
	}
	out := fmt.Sprintf("at least %d %s within %s on one endpoint", c.Min, what, shortDuration(c.Window))
	if len(c.By) > 0 {
		out += " with the same " + strings.Join(c.By, " and ")
	}
	return out
}

func shortDuration(d time.Duration) string {
	for _, u := range []struct {
		d time.Duration
		s string
	}{{24 * time.Hour, "d"}, {time.Hour, "h"}, {time.Minute, "m"}} {
		if d >= u.d && d%u.d == 0 {
			return strconv.Itoa(int(d/u.d)) + u.s
		}
	}
	return strconv.Itoa(int(d/time.Second)) + "s"
}

var windowRe = regexp.MustCompile(`^([0-9]{1,6})([smhd])$`)

func (p *docParser) window(n *yaml.Node) time.Duration {
	m := windowRe.FindStringSubmatch(strings.TrimSpace(n.Value))
	if n.Kind != yaml.ScalarNode || m == nil {
		p.fail(n, "%q is not a time span; write a number and s, m, h or d, such as 5m", n.Value)
	}
	num, _ := strconv.Atoi(m[1])
	d := time.Duration(num) * map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour}[m[2]]
	if d <= 0 || d > MaxWindow {
		p.fail(n, "a time span is between 1s and %s", shortDuration(MaxWindow))
	}
	return d
}

// minimum turns "more than n" or "at least n" into the number to reach.
func minimum(text string, more bool) (int, error) {
	n, err := strconv.Atoi(text)
	if err != nil {
		return 0, fmt.Errorf("%q is not a whole number", text)
	}
	if more && n <= MaxCount {
		n++
	}
	if n < 1 || n > MaxCount {
		return 0, fmt.Errorf("a count is between 1 and %d", MaxCount)
	}
	return n, nil
}

const onlyMore = "only \"more than\" (>, gt) and \"at least\" (>=, gte) are supported: events are counted as they arrive, and that a count stays low or ends at a number is not known before the time is over"

var aggTok = regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_.-]*|[<>=!]+|[0-9]+|\S`)

// aggregation parses what follows the condition's "|".
func (cp *condParser) aggregation(bar ctok, cat category) *Count {
	var toks []ctok
	for _, loc := range aggTok.FindAllStringIndex(cp.n.Value[bar.col+1:], -1) {
		toks = append(toks, ctok{cp.n.Value[bar.col+1+loc[0] : bar.col+1+loc[1]], bar.col + 1 + loc[0]})
	}
	next := func(what string) ctok {
		if len(toks) == 0 {
			cp.failTok(ctok{col: len(cp.n.Value)}, "the aggregation ends early; expected %s", what)
		}
		t := toks[0]
		toks = toks[1:]
		return t
	}
	peek := func(text string) bool { return len(toks) > 0 && strings.EqualFold(toks[0].text, text) }

	fn := next("count()")
	switch strings.ToLower(fn.text) {
	case "count":
	case "near":
		cp.failTok(fn, "near is not supported: mustra counts events, it does not relate different ones in time")
	default:
		cp.failTok(fn, "aggregation %q is not supported; use count()", fn.text)
	}
	if t := next("("); t.text != "(" {
		cp.failTok(t, "expected ( after count")
	}
	c := &Count{}
	if !peek(")") {
		c.Field = cp.countField(next("a field or )"), cat, false)
	}
	if t := next(")"); t.text != ")" {
		cp.failTok(t, "expected ), found %q", t.text)
	}
	if peek("by") {
		next("by")
		for {
			if f := cp.countField(next("a field"), cat, true); f != "" && !contains(c.By, f) {
				c.By = append(c.By, f)
			}
			if !peek(",") {
				break
			}
			next(",")
		}
		if len(c.By) > maxBy {
			cp.failTok(bar, "at most %d fields after by", maxBy)
		}
	}
	op := next("> or >=")
	if op.text != ">" && op.text != ">=" {
		if strings.Trim(op.text, "<>=!") == "" {
			cp.failTok(op, onlyMore)
		}
		cp.failTok(op, "expected > or >=, found %q", op.text)
	}
	num := next("a number")
	n, err := minimum(num.text, op.text == ">")
	if err != nil {
		cp.failTok(num, "%s", err)
	}
	c.Min = n
	if len(toks) > 0 {
		cp.failTok(toks[0], "unexpected %q after the count", toks[0].text)
	}
	return c
}

func (cp *condParser) countField(t ctok, cat category, by bool) string {
	name, msg := checkCountField(t.text, by, cat)
	if msg != "" {
		cp.failTok(t, "%s", msg)
	}
	return name
}

// checkCountField returns the field to use, empty for one that names the
// endpoint, or what is wrong with it.
func checkCountField(name string, by bool, cats ...category) (string, string) {
	if endpointFields[name] {
		if by {
			return "", ""
		}
		return "", fmt.Sprintf("mustra counts on each endpoint by itself, so there is only ever one %s", name)
	}
	for _, cat := range cats {
		if !cat.fields[name] {
			known := make([]string, 0, len(cat.fields))
			for f := range cat.fields {
				known = append(known, f)
			}
			slices.Sort(known)
			return "", fmt.Sprintf("field %q is not in mustra's %s events; available: %s", name, cat.kind, strings.Join(known, ", "))
		}
	}
	return name, ""
}

// correlation is a correlation document before the rules it names are found.
type correlation struct {
	p        *docParser
	refs     []*yaml.Node
	by       []*yaml.Node
	field    *yaml.Node
	generate bool
}

func (p *docParser) correlation(r *Rule, n, generate *yaml.Node) *correlation {
	if n.Kind != yaml.MappingNode {
		p.fail(n, "correlation must be a mapping")
	}
	c := &correlation{p: p}
	r.Count = &Count{}
	var kind, span, cond *yaml.Node
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		switch k.Value {
		case "type":
			kind = v
		case "rules":
			c.refs = p.names(v)
		case "group-by":
			c.by = p.names(v)
		case "timespan":
			span = v
		case "condition":
			cond = v
		case "generate":
			generate = v
		case "aliases":
			p.fail(k, "aliases are not supported; group by a field that every rule's events have")
		default:
			p.fail(k, "unknown correlation key %q", k.Value)
		}
	}
	if kind == nil {
		p.fail(n, "a correlation needs a type: event_count or value_count")
	}
	switch kind.Value {
	case "event_count", "value_count":
	default:
		p.fail(kind, "correlation type %q is not supported; mustra evaluates event_count and value_count", kind.Value)
	}
	if len(c.refs) == 0 || len(c.refs) > maxParts {
		p.fail(n, "a correlation names between 1 and %d rules", maxParts)
	}
	if len(c.by) > maxBy {
		p.fail(c.by[0], "at most %d fields in group-by", maxBy)
	}
	if span == nil {
		p.fail(n, "a correlation needs a timespan, such as 5m")
	}
	r.Count.Window = p.window(span)
	if cond == nil || cond.Kind != yaml.MappingNode {
		p.fail(n, "a correlation needs a condition, such as gte: 10")
	}
	for i := 0; i+1 < len(cond.Content); i += 2 {
		k, v := cond.Content[i], cond.Content[i+1]
		switch k.Value {
		case "gt", "gte":
			if r.Count.Min != 0 {
				p.fail(k, "give one of gt and gte")
			}
			num, err := minimum(v.Value, k.Value == "gt")
			if err != nil {
				p.fail(v, "%s", err)
			}
			r.Count.Min = num
		case "lt", "lte", "eq", "neq":
			p.fail(k, "%s", onlyMore)
		case "field":
			if v.Kind != yaml.ScalarNode || v.Value == "" {
				p.fail(v, "field names one field")
			}
			c.field = v
		default:
			p.fail(k, "unknown condition %q", k.Value)
		}
	}
	if r.Count.Min == 0 {
		p.fail(cond, "the condition needs gt or gte")
	}
	if (kind.Value == "value_count") != (c.field != nil) {
		if c.field == nil {
			p.fail(cond, "value_count needs the field whose values are counted")
		}
		p.fail(c.field, "event_count counts events, not a field; use value_count")
	}
	if generate != nil {
		c.generate, _ = strconv.ParseBool(generate.Value)
	}
	return c
}

// names reads one name or a list of them.
func (p *docParser) names(n *yaml.Node) []*yaml.Node {
	list := []*yaml.Node{n}
	if n.Kind == yaml.SequenceNode {
		list = n.Content
	}
	for _, x := range list {
		if x.Kind != yaml.ScalarNode || x.Value == "" {
			p.fail(x, "expected a name or a list of names")
		}
	}
	return list
}

// resolve finds the rules a correlation names among the others of the text
// and completes r with them.
func (c *correlation) resolve(r *Rule, among []*Rule) (err *Error) {
	defer func() {
		if x := recover(); x != nil {
			b, ok := x.(bail)
			if !ok {
				panic(x)
			}
			err = b.err
		}
	}()
	var cats []category
	var sources, catNames []string
	for _, ref := range c.refs {
		var found *Rule
		for _, o := range among {
			if o.ID == ref.Value || o.name == ref.Value {
				if found != nil {
					c.p.fail(ref, "more than one rule here is called %q", ref.Value)
				}
				found = o
			}
		}
		switch {
		case found == nil:
			c.p.fail(ref, "no usable rule here has the name or id %q: a correlation comes in one text with the rules it names, separated by ---, and correlations of correlations are not supported", ref.Value)
		case found.Count != nil:
			c.p.fail(ref, "rule %q counts events itself, and a correlation of counts is not supported", ref.Value)
		case slices.Contains(r.parts, found):
			continue
		}
		r.parts = append(r.parts, found)
		cats = append(cats, categories[found.Logsource.Category])
		if !contains(catNames, found.Logsource.Category) {
			catNames = append(catNames, found.Logsource.Category)
		}
		sources = append(sources, found.Source)
		for _, f := range found.Fields {
			if !contains(r.Fields, f) {
				r.Fields = append(r.Fields, f)
			}
		}
	}
	use := func(n *yaml.Node, by bool) string {
		name, msg := checkCountField(n.Value, by, cats...)
		if msg != "" {
			c.p.fail(n, "%s", msg)
		}
		return name
	}
	for _, n := range c.by {
		if f := use(n, true); f != "" && !contains(r.Count.By, f) {
			r.Count.By = append(r.Count.By, f)
		}
	}
	if c.field != nil {
		r.Count.Field = use(c.field, false)
	}
	for _, f := range r.Count.fields() {
		if !contains(r.Fields, f) {
			r.Fields = append(r.Fields, f)
		}
	}
	slices.Sort(r.Fields)
	r.Logsource.Category = strings.Join(catNames, ", ")
	r.Source = strings.Join(append(sources, r.Source), "\n---\n")
	return nil
}
