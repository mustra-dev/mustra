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

// Rules about more than one event: "| count()" in a condition, and
// event_count, value_count, temporal and temporal_ordered correlations. All
// come down to a Count.

// Count says when enough events have been seen.
type Count struct {
	// Field is whose different values are counted; empty counts events.
	Field string
	// Endpoints is set when Field names the endpoint: how many different
	// ones is counted, over all of them.
	Endpoints bool
	// Fleet counts the events of all endpoints together (fleetKey).
	Fleet bool
	// By are the fields whose values are counted apart. Without Fleet, and
	// unless they are what is counted, endpoints are always counted apart.
	By []string
	// Min is reached when that many are seen within Window.
	Min    int
	Window time.Duration
	// Rules are the titles of the rules of a temporal correlation, which
	// counts how many of them matched. With Ordered they have to match one
	// after another, as listed.
	Rules   []string
	Ordered bool

	// aliases gives, for a name in By that is no field itself, the field
	// each rule of the correlation has it in.
	aliases map[string][]string
	// byEndpoint is the name for the endpoint that was given after "by".
	byEndpoint string
	// Of are the titles of the rules whose matches an event_count of rules
	// that count themselves adds up.
	Of []string
}

const (
	// MaxCount bounds what has to be remembered to see a count reached.
	MaxCount = 5000
	// MaxWindow is the longest timeframe.
	MaxWindow = 7 * 24 * time.Hour
	maxBy     = 5
	maxParts  = 20
	// maxNested bounds the counts within counts of one rule, each of which
	// remembers events of its own.
	maxNested = 40
)

// endpointFields are names Sigma rules use for the computer. mustra counts
// each endpoint on its own, so grouping by one changes nothing; counting its
// different values counts endpoints.
var endpointFields = map[string]bool{"ComputerName": true, "Computer": true, "Hostname": true}

// fleetKey is mustra's own key of a rule. Sigma has nothing to say whether a
// count is for each computer; here it is, and this one says otherwise.
const fleetKey = "mustra_fleet"

// fleet reads fleetKey of a rule whose condition is known.
func (p *docParser) fleet(r *Rule, n *yaml.Node) {
	if n == nil {
		return
	}
	on, err := strconv.ParseBool(n.Value)
	switch {
	case n.Kind != yaml.ScalarNode || err != nil:
		p.fail(n, "%s is true or false", fleetKey)
	case on && r.Count == nil:
		p.fail(n, "%s is for a rule that counts events or relates them; this one matches single events", fleetKey)
	case on && r.Count.byEndpoint != "":
		p.fail(n, byInFleet, r.Count.byEndpoint)
	case on:
		r.Count.Fleet = true
	}
}

const byInFleet = "with " + fleetKey + " the events of all endpoints are counted together, so not by %s; leave one of the two out"

// parts are the rules of a correlation. What one that counts itself is grouped
// by are its own fields already.
func (c *Count) fields(parts []*Rule) []string {
	plain := len(parts) == 0 || slices.ContainsFunc(parts, func(p *Rule) bool { return p.Count == nil })
	var out []string
	add := func(f string) {
		if !contains(out, f) {
			out = append(out, f)
		}
	}
	for _, f := range c.By {
		if per := c.aliases[f]; per != nil {
			for i, f := range per {
				if parts[i].Count == nil {
					add(f)
				}
			}
			continue
		}
		if plain {
			add(f)
		}
	}
	if c.Field != "" && !c.Endpoints && plain {
		add(c.Field)
	}
	return out
}

// values are those of By for an event that the rule numbered part matched.
func (c *Count) values(part int, fields map[string]string) []string {
	out := make([]string, len(c.By))
	for i, f := range c.By {
		if per := c.aliases[f]; per != nil {
			f = per[part]
		}
		out[i] = fields[f]
	}
	return out
}

// String says the count in words.
func (c *Count) String() string {
	what := c.What()
	if c.Field != "" {
		what = "different values of " + c.Field
	}
	if c.Endpoints {
		what = "different endpoints"
	}
	out := fmt.Sprintf("at least %d %s", c.Min, what)
	switch {
	case c.Ordered:
		out = "all of its rules in order"
	case len(c.Rules) > 0 && c.Min == len(c.Rules):
		out = "all of its rules"
	case len(c.Rules) > 0:
		out = fmt.Sprintf("at least %d of its %d rules", c.Min, len(c.Rules))
	}
	if len(c.Rules) > 0 {
		out += " (" + strings.Join(c.Rules, map[bool]string{true: ", then ", false: ", "}[c.Ordered]) + ")"
	}
	out += " within " + shortDuration(c.Window)
	switch {
	case c.Fleet && !c.Endpoints:
		out += " over all endpoints"
	case !c.Endpoints:
		out += " on one endpoint"
	}
	if len(c.By) > 0 {
		out += " with the same " + strings.Join(c.By, " and ")
	}
	return out
}

// What is counted, when that is neither values of a field nor endpoints.
func (c *Count) What() string {
	if len(c.Of) == 0 {
		return "events"
	}
	return "matches of " + strings.Join(c.Of, " or ")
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
		cp.failTok(fn, "near is not supported; write a rule for each event and a correlation of type temporal that names them")
	default:
		cp.failTok(fn, "aggregation %q is not supported; use count()", fn.text)
	}
	if t := next("("); t.text != "(" {
		cp.failTok(t, "expected ( after count")
	}
	c := &Count{}
	if !peek(")") {
		c.Field = cp.countField(next("a field or )"), cat, false)
		c.Endpoints = endpointFields[c.Field]
	}
	if t := next(")"); t.text != ")" {
		cp.failTok(t, "expected ), found %q", t.text)
	}
	if peek("by") {
		next("by")
		for {
			t := next("a field")
			if c.Endpoints && endpointFields[t.text] {
				cp.failTok(t, "%s", sameEndpoint)
			}
			if endpointFields[t.text] {
				c.byEndpoint = t.text
			}
			if f := cp.countField(t, cat, true); f != "" && !contains(c.By, f) {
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

const sameEndpoint = "endpoints cannot be counted for each endpoint: there is only ever one"

// checkCountField returns the field to use, empty for one that names the
// endpoint after "by", or what is wrong with it.
func checkCountField(name string, by bool, cats ...category) (string, string) {
	if endpointFields[name] {
		if by {
			return "", ""
		}
		return name, ""
	}
	for _, cat := range cats {
		if !cat.has(name) && len(cat.fields) == 0 && cat.of != "" {
			return "", fmt.Sprintf("rule %q does not count by any field, so there is no %q to use of it", cat.of, name)
		}
		if !cat.has(name) {
			known := make([]string, 0, len(cat.fields))
			for f := range cat.fields {
				known = append(known, f)
			}
			slices.Sort(known)
			if cat.of != "" {
				return "", fmt.Sprintf("field %q is not one that rule %q counts by; available: %s", name, cat.of, strings.Join(known, ", "))
			}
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
	aliases  *yaml.Node
	min      *yaml.Node // the number in the condition
	temporal bool
	generate bool
	done     bool // resolve has returned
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
			if v.Kind != yaml.MappingNode {
				p.fail(v, "aliases must be a mapping of names to rules and their fields")
			}
			c.aliases = v
		default:
			p.fail(k, "unknown correlation key %q", k.Value)
		}
	}
	if kind == nil {
		p.fail(n, "a correlation needs a type: event_count, value_count, temporal or temporal_ordered")
	}
	switch kind.Value {
	case "event_count", "value_count":
	case "temporal", "temporal_ordered":
		c.temporal, r.Count.Ordered = true, kind.Value == "temporal_ordered"
	default:
		p.fail(kind, "correlation type %q is not supported; mustra evaluates event_count, value_count, temporal and temporal_ordered", kind.Value)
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
	if cond == nil && c.temporal {
		cond = &yaml.Node{Kind: yaml.MappingNode} // all of the rules
	}
	if cond == nil {
		p.fail(n, "a correlation needs a condition, such as gte: 10")
	}
	if cond.Kind != yaml.MappingNode {
		p.fail(cond, "the condition of a correlation is a mapping, such as gte: 10; an expression over the rules is not supported")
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
			r.Count.Min, c.min = num, v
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
	if r.Count.Min == 0 && !c.temporal {
		p.fail(cond, "the condition needs gt or gte")
	}
	if (kind.Value == "value_count") != (c.field != nil) {
		if c.field == nil {
			p.fail(cond, "value_count needs the field whose values are counted")
		}
		p.fail(c.field, "%s does not count the values of a field; use value_count", kind.Value)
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
// and completes r with them. A plain rule goes before a correlation of the same
// name. ready completes a correlation first; it says whether that one is
// waiting for this one, and what is wrong with it.
func (c *correlation) resolve(r *Rule, plain, corrs []*Rule, ready func(*Rule) (circle bool, err *Error)) (err *Error) {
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
	var catNames []string
	for _, ref := range c.refs {
		var found *Rule
		for _, among := range [][]*Rule{plain, corrs} {
			for _, o := range among {
				if o.ID == ref.Value || o.name == ref.Value {
					if found != nil {
						c.p.fail(ref, "more than one rule here is called %q", ref.Value)
					}
					found = o
				}
			}
			if found != nil {
				break
			}
		}
		if found != nil && slices.Contains(corrs, found) {
			circle, bad := ready(found)
			if circle {
				c.p.fail(ref, "rule %q waits for this one in turn", ref.Value)
			}
			if bad != nil {
				found = nil
			}
		}
		switch {
		case found == nil:
			c.p.fail(ref, "no usable rule here has the name or id %q: a correlation comes in one text with the rules it names, separated by ---", ref.Value)
		case found.Count != nil && (found.Count.Fleet || found.Count.Endpoints) && (!r.Count.Fleet || r.Count.Endpoints):
			c.p.fail(ref, "rule %q counts over all endpoints, so it belongs to none of them; add %s: true to this correlation", ref.Value, fleetKey)
		case slices.Contains(r.parts, found) && c.temporal:
			c.p.fail(ref, "rule %q is named twice; to wait for several events of one rule, use event_count", ref.Value)
		case slices.Contains(r.parts, found):
			continue
		}
		r.parts = append(r.parts, found)
		cats = append(cats, found.groupedBy())
		for _, name := range strings.Split(found.Logsource.String(), ", ") {
			if !contains(catNames, name) {
				catNames = append(catNames, name)
			}
		}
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
	if c.temporal {
		all := len(r.parts)
		switch {
		case all < 2:
			c.p.fail(c.refs[0], "a temporal correlation relates at least two rules")
		case c.min == nil:
			r.Count.Min = all
		case r.Count.Min > all:
			c.p.fail(c.min, "only %d rules are named, so no more can match", all)
		case r.Count.Ordered && r.Count.Min != all:
			c.p.fail(c.min, "temporal_ordered waits for all of its %d rules; leave the condition out", all)
		}
		for _, part := range r.parts {
			r.Count.Rules = append(r.Count.Rules, part.Title)
		}
	}
	if c.field != nil {
		r.Count.Field = use(c.field, false)
		r.Count.Endpoints = endpointFields[r.Count.Field]
	}
	if n := r.counts(); n > maxNested {
		c.p.fail(c.refs[0], "with those it names, and those they name, this correlation needs %d counts of its own; at most %d are supported", n, maxNested)
	}
	if !c.temporal && c.field == nil && slices.ContainsFunc(r.parts, func(p *Rule) bool { return p.Count != nil }) {
		for _, part := range r.parts {
			r.Count.Of = append(r.Count.Of, part.Title)
		}
	}
	aliases := c.readAliases(r, cats)
	for _, n := range c.by {
		per, ok := aliases[n.Value]
		if r.Count.Endpoints && (ok && per == nil || !ok && endpointFields[n.Value]) {
			c.p.fail(n, "%s", sameEndpoint)
		}
		if ok {
			if per == nil && r.Count.Fleet {
				c.p.fail(n, byInFleet, n.Value)
			}
			if per != nil && !contains(r.Count.By, n.Value) {
				r.Count.By = append(r.Count.By, n.Value)
				if r.Count.aliases == nil {
					r.Count.aliases = map[string][]string{}
				}
				r.Count.aliases[n.Value] = per
			}
			continue
		}
		if r.Count.Fleet && endpointFields[n.Value] {
			c.p.fail(n, byInFleet, n.Value)
		}
		if f := use(n, true); f != "" && !contains(r.Count.By, f) {
			r.Count.By = append(r.Count.By, f)
		}
	}
	for _, f := range r.Count.fields(r.parts) {
		if !contains(r.Fields, f) {
			r.Fields = append(r.Fields, f)
		}
	}
	slices.Sort(r.Fields)
	r.Logsource.Category = strings.Join(catNames, ", ")
	var sources []string
	r.walk(map[*Rule]bool{}, func(p *Rule) { sources = append(sources, p.own) })
	r.Source = strings.Join(sources, "\n---\n")
	return nil
}

// groupedBy is what another rule can know of an event of this one: its fields,
// or for a rule that counts, the values its events share.
func (r *Rule) groupedBy() category {
	if r.Count == nil {
		return r.cat
	}
	c := category{of: r.Title, fields: map[string]bool{}}
	for _, f := range r.Count.By {
		c.fields[f] = true
	}
	return c
}

// counts is how many counts it takes to evaluate the rule. One that two others
// name is counted for each of them.
func (r *Rule) counts() int {
	if r.Count == nil {
		return 0
	}
	n := 1
	for _, p := range r.parts {
		n = min(n+p.counts(), 1<<20)
	}
	return n
}

// readAliases returns the field each part has an alias in, or nil for one
// that means the endpoint.
func (c *correlation) readAliases(r *Rule, cats []category) map[string][]string {
	if c.aliases == nil {
		return nil
	}
	if len(c.aliases.Content) > 2*maxBy {
		c.p.fail(c.aliases, "at most %d aliases", maxBy)
	}
	out := map[string][]string{}
	for i := 0; i+1 < len(c.aliases.Content); i += 2 {
		k, v := c.aliases.Content[i], c.aliases.Content[i+1]
		if k.Value == "" || v.Kind != yaml.MappingNode {
			c.p.fail(v, "an alias names, for each rule, the field to use")
		}
		if _, twice := out[k.Value]; twice {
			c.p.fail(k, "alias %q is given twice", k.Value)
		}
		per, given, endpoint := make([]string, len(r.parts)), make([]bool, len(r.parts)), 0
		for j := 0; j+1 < len(v.Content); j += 2 {
			ref, field := v.Content[j], v.Content[j+1]
			part := slices.IndexFunc(r.parts, func(o *Rule) bool { return ref.Value != "" && (o.ID == ref.Value || o.name == ref.Value) })
			if part < 0 {
				c.p.fail(ref, "%q is not one of the rules of this correlation", ref.Value)
			}
			if given[part] {
				c.p.fail(ref, "alias %q has two fields for one rule", k.Value)
			}
			name, msg := checkCountField(field.Value, true, cats[part])
			if msg != "" {
				c.p.fail(field, "%s", msg)
			}
			if name == "" {
				endpoint++
			}
			per[part], given[part] = name, true
		}
		if miss := slices.Index(given, false); miss >= 0 {
			c.p.fail(k, "alias %q has no field for rule %q", k.Value, r.parts[miss].Title)
		}
		if endpoint > 0 && endpoint < len(per) {
			c.p.fail(k, "alias %q means the endpoint for some rules and a field for others", k.Value)
		}
		if endpoint > 0 {
			per = nil
		}
		out[k.Value] = per
	}
	return out
}
