// Package sigma parses Sigma detection rules and evaluates them against
// mustra's event streams (process starts, file events, network, DNS and
// registry recorder events).
//
// Supported: one rule per YAML document (several documents per file,
// separated by ---); logsource categories listed in Categories and the event
// logs listed in Services; detection
// search identifiers that are a map (fields ANDed), a list of maps (ORed)
// or a list of keywords; values that are strings (with * and ? wildcards
// and \ escapes), numbers, booleans and null, or lists of them (ORed, or
// ANDed with |all); the modifiers contains, startswith, endswith, all,
// re (with i, m, s), cased, base64, base64offset, wide / utf16le,
// utf16be, utf16 (before base64), windash, cidr, gt, gte, lt, lte and
// exists; and conditions with and, or, not, parentheses, "1 of x*",
// "all of x*", "N of", "1 of them" and "all of them", or a list of
// conditions (ORed). A condition may end in "| count(field) by field, ... >
// N" (or >=) together with a timeframe, and a document may be an
// event_count, value_count, temporal or temporal_ordered correlation of
// rules in the same text, with aliases, also of such as count themselves;
// Counter keeps what they wait for.
//
// Refused with a line and column: near and the other aggregations, upper
// limits on a count, conditions that are an
// expression over rules, collection (action: global) documents, logsource
// services or categories mustra does not collect, and fields
// its events do not carry. Matching is case-insensitive unless |cased is
// given; re is case-sensitive unless |i is given; a regular expression is
// Go's RE2.
package sigma

import (
	"encoding/base64"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"go.yaml.in/yaml/v3"
)

// Error is a refusal at a position in the source. Doc is the 1-based
// document number within the file.
type Error struct {
	Doc   int    `json:"doc"`
	Title string `json:"rule,omitempty"`
	Line  int    `json:"line"`
	Col   int    `json:"column"`
	Msg   string `json:"message"`
}

func (e *Error) Error() string {
	if e.Title != "" {
		return fmt.Sprintf("line %d, column %d (rule %q): %s", e.Line, e.Col, e.Title, e.Msg)
	}
	return fmt.Sprintf("line %d, column %d: %s", e.Line, e.Col, e.Msg)
}

// Logsource is the rule's logsource block as written.
type Logsource struct {
	Category string `json:"category,omitempty"`
	Product  string `json:"product,omitempty"`
	Service  string `json:"service,omitempty"`
}

// String is the category, or product/service.
func (l Logsource) String() string {
	if l.Service == "" {
		return l.Category
	}
	return l.Product + "/" + l.Service
}

// Rule is one compiled Sigma rule.
type Rule struct {
	Title       string
	ID          string
	Description string
	Level       string
	Status      string
	Author      string
	Tags        []string
	Logsource   Logsource
	// Kind is the mustra event stream the rule reads; empty for a
	// correlation, whose Parts have one each.
	Kind string
	// Count is set for a rule about a number of events. Match then says
	// whether an event is one to be counted.
	Count *Count
	// Fields are the Sigma fields the detection reads.
	Fields []string
	Source string
	Line   int

	ops      []string
	product  string
	cond     cnode
	searches map[string]search
	name     string  // what correlations call it, besides its ID
	parts    []*Rule // of a correlation: the rules it names, some of which can count themselves
	own      string  // its own document; Source also has those of its parts
	cat      category
	ids      []string // of a log category: its events
	pins     []string // of a log: the event IDs that can match; see setPins
}

// Parts are the rules that match single events: the rule itself, or the
// ones a correlation refers to, also through other correlations.
func (r *Rule) Parts() []*Rule {
	var out []*Rule
	r.walk(map[*Rule]bool{}, func(p *Rule) {
		if len(p.parts) == 0 {
			out = append(out, p)
		}
	})
	return out
}

// walk visits the rules that r refers to and then r, each once.
func (r *Rule) walk(seen map[*Rule]bool, visit func(*Rule)) {
	if seen[r] {
		return
	}
	seen[r] = true
	for _, p := range r.parts {
		p.walk(seen, visit)
	}
	visit(r)
}

// Kinds are the event streams the rule reads.
func (r *Rule) Kinds() []string {
	var out []string
	for _, p := range r.Parts() {
		if !contains(out, p.Kind) {
			out = append(out, p.Kind)
		}
	}
	return out
}

// Event is one mustra event, with its fields under their Sigma names.
type Event struct {
	Kind   string
	Op     string
	OS     string // linux, windows, darwin or macos; empty matches any product
	Fields map[string]string
}

// Match reports whether the event satisfies the rule.
func (r *Rule) Match(ev Event) bool {
	if len(r.parts) > 0 {
		for _, p := range r.parts {
			if p.Match(ev) {
				return true
			}
		}
		return false
	}
	if ev.Kind != r.Kind {
		return false
	}
	if len(r.ops) > 0 && !contains(r.ops, ev.Op) {
		return false
	}
	if len(r.ids) > 0 && !contains(r.ids, ev.Fields["EventID"]) {
		return false
	}
	if r.product != "" && ev.OS != "" {
		os := strings.ToLower(ev.OS)
		if os == "darwin" {
			os = "macos"
		}
		if os != r.product {
			return false
		}
	}
	return r.cond.eval(r.searches, ev.Fields)
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

var docSep = regexp.MustCompile(`(?m)^---[ \t]*\r?$`)

// Parse compiles every document in src. Documents with an error are left
// out and reported; the others are returned, except the rules a correlation
// refers to: they are part of its Source and are returned on their own only
// if it says "generate: true".
func Parse(src string) ([]*Rule, []*Error) {
	type document struct {
		rule *Rule
		corr *correlation
		err  *Error
	}
	var docs []document
	starts := []int{0}
	for _, loc := range docSep.FindAllStringIndex(src, -1) {
		starts = append(starts, loc[1])
	}
	for i, start := range starts {
		end := len(src)
		if i+1 < len(starts) {
			// back up over the separator line itself
			end = strings.LastIndex(src[:starts[i+1]], "---")
		}
		chunk := src[start:end]
		if strings.TrimSpace(stripComments(chunk)) == "" {
			continue
		}
		lineOffset := strings.Count(src[:start], "\n")
		r, corr, err := parseDoc(chunk, lineOffset)
		if err == nil {
			lead := chunk[:len(chunk)-len(strings.TrimLeft(chunk, " \t\r\n"))]
			r.Line = lineOffset + 1 + strings.Count(lead, "\n")
			r.own = strings.TrimSpace(chunk)
			r.Source = r.own
		}
		docs = append(docs, document{r, corr, err})
	}
	if len(docs) == 0 {
		return nil, []*Error{{Doc: 1, Line: 1, Col: 1, Msg: "no rules found"}}
	}
	// A correlation may come before the rules it refers to, which may be
	// correlations as well.
	var plain, corrs []*Rule
	index := map[*Rule]int{}
	for i, d := range docs {
		switch {
		case d.err != nil:
		case d.corr == nil:
			plain = append(plain, d.rule)
		default:
			corrs = append(corrs, d.rule)
			index[d.rule] = i
		}
	}
	started := map[int]bool{}
	var resolve func(i int) (circle bool)
	resolve = func(i int) bool {
		if started[i] {
			return !docs[i].corr.done
		}
		started[i] = true
		docs[i].err = docs[i].corr.resolve(docs[i].rule, plain, corrs, func(r *Rule) (bool, *Error) {
			circle := resolve(index[r])
			return circle, docs[index[r]].err
		})
		docs[i].corr.done = true
		return false
	}
	part := map[*Rule]bool{}
	alone := map[*Rule]bool{}
	for i, d := range docs {
		if d.err != nil || d.corr == nil {
			continue
		}
		if resolve(i); docs[i].err != nil {
			continue
		}
		for _, p := range d.rule.parts {
			part[p] = true
			alone[p] = alone[p] || d.corr.generate
		}
	}
	var rules []*Rule
	var errs []*Error
	for i, d := range docs {
		switch {
		case d.err != nil:
			d.err.Doc = i + 1
			errs = append(errs, d.err)
		case !part[d.rule] || alone[d.rule]:
			rules = append(rules, d.rule)
		}
	}
	return rules, errs
}

func stripComments(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			b.WriteString(l + "\n")
		}
	}
	return b.String()
}

type bail struct{ err *Error }

type docParser struct {
	off   int
	title string
}

func (p *docParser) fail(n *yaml.Node, format string, args ...any) {
	line, col := 1, 1
	if n != nil {
		line, col = n.Line, n.Column
	}
	panic(bail{&Error{Title: p.title, Line: line + p.off, Col: col, Msg: fmt.Sprintf(format, args...)}})
}

func (p *docParser) failAt(line, col int, format string, args ...any) {
	panic(bail{&Error{Title: p.title, Line: line + p.off, Col: col, Msg: fmt.Sprintf(format, args...)}})
}

// parseDoc compiles one document. For a correlation it returns what is left
// to do once every document has been read.
func parseDoc(src string, lineOffset int) (r *Rule, corr *correlation, err *Error) {
	p := &docParser{off: lineOffset}
	defer func() {
		if x := recover(); x != nil {
			b, ok := x.(bail)
			if !ok {
				panic(x)
			}
			r, corr, err = nil, nil, b.err
		}
	}()
	var root yaml.Node
	if e := yaml.Unmarshal([]byte(src), &root); e != nil {
		line := 1
		msg := e.Error()
		if m := regexp.MustCompile(`line (\d+)`).FindStringSubmatch(msg); m != nil {
			line, _ = strconv.Atoi(m[1])
		}
		msg = strings.TrimPrefix(msg, "yaml: ")
		return nil, nil, &Error{Line: line + lineOffset, Col: 1, Msg: "not valid YAML: " + msg}
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		p.fail(&root, "a Sigma rule is a YAML mapping")
	}
	top := root.Content[0]
	r = &Rule{}
	get := func(key string) *yaml.Node {
		for i := 0; i+1 < len(top.Content); i += 2 {
			if top.Content[i].Value == key {
				return top.Content[i+1]
			}
		}
		return nil
	}
	if n := get("title"); n != nil {
		r.Title = n.Value
		p.title = n.Value
	}
	if n := get("action"); n != nil {
		p.fail(n, "rule collections (action: %s) are not supported: import each rule complete", n.Value)
	}
	if r.Title == "" {
		p.fail(top, "a rule needs a title")
	}
	str := func(key string) string {
		if n := get(key); n != nil && n.Kind == yaml.ScalarNode {
			return n.Value
		}
		return ""
	}
	r.ID, r.Description, r.Level, r.Status, r.Author = str("id"), str("description"), strings.ToLower(str("level")), str("status"), str("author")
	if n := get("tags"); n != nil && n.Kind == yaml.SequenceNode {
		for _, t := range n.Content {
			r.Tags = append(r.Tags, t.Value)
		}
	}
	r.name = str("name")
	if n := get("correlation"); n != nil {
		for _, key := range []string{"logsource", "detection"} {
			if d := get(key); d != nil {
				p.fail(d, "a correlation has no %s of its own; it counts the events of the rules it refers to", key)
			}
		}
		c := p.correlation(r, n, get("generate"))
		p.fleet(r, get(fleetKey))
		return r, c, nil
	}
	ls := get("logsource")
	if ls == nil || ls.Kind != yaml.MappingNode {
		p.fail(top, "a rule needs a logsource")
	}
	p.logsource(r, ls)
	det := get("detection")
	if det == nil || det.Kind != yaml.MappingNode {
		p.fail(top, "a rule needs a detection mapping")
	}
	p.detection(r, det)
	p.fleet(r, get(fleetKey))
	return r, nil, nil
}

func (p *docParser) logsource(r *Rule, ls *yaml.Node) {
	var catNode, prodNode, svcNode *yaml.Node
	for i := 0; i+1 < len(ls.Content); i += 2 {
		k, v := ls.Content[i], ls.Content[i+1]
		switch k.Value {
		case "category":
			r.Logsource.Category, catNode = strings.ToLower(v.Value), v
		case "product":
			r.Logsource.Product, prodNode = strings.ToLower(v.Value), v
		case "service":
			r.Logsource.Service, svcNode = strings.ToLower(v.Value), v
		case "definition":
		default:
			p.fail(k, "unknown logsource key %q", k.Value)
		}
	}
	cat, ok := categories[r.Logsource.Category]
	switch {
	case catNode != nil && svcNode != nil:
		p.fail(svcNode, "give a category or a service, not both")
	case svcNode != nil:
		cat = p.service(svcNode, r.Logsource.Product)
	case catNode == nil:
		p.fail(ls, "logsource needs a category or a service; mustra evaluates rules on: %s", categoryList())
	case !ok:
		p.fail(catNode, "mustra does not collect logsource category %q; it evaluates rules on: %s", catNode.Value, categoryList())
	}
	switch r.Logsource.Product {
	case "":
		if len(cat.products) == 1 {
			r.product = cat.products[0]
			if svcNode != nil {
				r.Logsource.Product = r.product
			}
		}
	case "windows", "linux", "macos":
		if !contains(cat.products, r.Logsource.Product) {
			p.fail(prodNode, "mustra sees %s events only on %s", r.Logsource.Category, strings.Join(cat.products, ", "))
		}
		r.product = r.Logsource.Product
	default:
		p.fail(prodNode, "product %q is not an operating system mustra manages (windows, linux, macos)", prodNode.Value)
	}
	r.Kind, r.ops, r.cat = cat.kind, cat.ops, cat
}

func categoryList() string {
	names := make([]string, 0, len(categories))
	for k := range categories {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// --- detection -------------------------------------------------------------

// search is one named search identifier: an OR of AND-groups, or keywords.
type search struct {
	groups      [][]fieldMatcher
	keywords    []valueMatcher
	allKeywords bool // every keyword has to be there, not only one
}

type fieldMatcher struct {
	field  string
	all    bool
	values []valueMatcher
	pins   []string // see logs.go
}

type valueMatcher func(v string, present bool) bool

func (s search) eval(fields map[string]string) bool {
	if len(s.keywords) > 0 {
		for _, kw := range s.keywords {
			found := false
			for _, v := range fields {
				if kw(v, true) {
					found = true
					break
				}
			}
			if found != s.allKeywords {
				return found
			}
		}
		return s.allKeywords
	}
	for _, g := range s.groups {
		ok := true
		for _, fm := range g {
			v, present := fields[fm.field]
			if v == "" {
				present = false
			}
			if !fm.eval(v, present) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func (fm fieldMatcher) eval(v string, present bool) bool {
	if fm.all {
		for _, m := range fm.values {
			if !m(v, present) {
				return false
			}
		}
		return len(fm.values) > 0
	}
	for _, m := range fm.values {
		if m(v, present) {
			return true
		}
	}
	return false
}

func (p *docParser) detection(r *Rule, det *yaml.Node) {
	r.searches = map[string]search{}
	var condNode, timeNode *yaml.Node
	fieldsUsed := map[string]bool{}
	cat := r.cat
	for i := 0; i+1 < len(det.Content); i += 2 {
		k, v := det.Content[i], det.Content[i+1]
		switch k.Value {
		case "condition":
			condNode = v
			continue
		case "timeframe":
			timeNode = v
			continue
		}
		r.searches[k.Value] = p.search(v, cat, fieldsUsed)
	}
	if condNode == nil {
		p.fail(det, "detection needs a condition")
	}
	var conds []cnode
	switch condNode.Kind {
	case yaml.ScalarNode:
		x, count := p.condition(condNode, r.searches, cat)
		conds, r.Count = append(conds, x), count
	case yaml.SequenceNode:
		for _, c := range condNode.Content {
			x, count := p.condition(c, r.searches, cat)
			if count != nil {
				p.fail(c, "a list of conditions cannot contain a count; write one rule for each")
			}
			conds = append(conds, x)
		}
	default:
		p.fail(condNode, "condition must be a string or a list of strings")
	}
	switch {
	case r.Count != nil && timeNode == nil:
		p.fail(condNode, "a count needs a timeframe, such as timeframe: 5m, next to the condition")
	case r.Count == nil && timeNode != nil:
		p.fail(timeNode, "timeframe is only for a condition that counts (| count() > N)")
	case r.Count != nil:
		r.Count.Window = p.window(timeNode)
		for _, f := range r.Count.fields(nil) {
			fieldsUsed[f] = true
		}
	}
	if len(conds) == 1 {
		r.cond = conds[0]
	} else {
		r.cond = &cOr{xs: conds}
	}
	p.setPins(r, cat, condNode)
	for f := range fieldsUsed {
		r.Fields = append(r.Fields, f)
	}
	sort.Strings(r.Fields)
}

func (p *docParser) search(n *yaml.Node, cat category, used map[string]bool) search {
	switch n.Kind {
	case yaml.MappingNode:
		// The key '|all' has no field name: keywords that must all be there.
		if len(n.Content) == 2 && n.Content[0].Value == "|all" {
			if n.Content[1].Kind != yaml.SequenceNode || len(n.Content[1].Content) == 0 {
				p.fail(n.Content[1], "|all needs a list of keywords")
			}
			return search{keywords: p.keywords(n.Content[1]), allKeywords: true}
		}
		return search{groups: [][]fieldMatcher{p.group(n, cat, used)}}
	case yaml.SequenceNode:
		if len(n.Content) == 0 {
			p.fail(n, "an empty list matches nothing")
		}
		if n.Content[0].Kind == yaml.ScalarNode {
			return search{keywords: p.keywords(n)}
		}
		var s search
		for _, item := range n.Content {
			if item.Kind != yaml.MappingNode {
				p.fail(item, "a list of field maps cannot mix in keywords")
			}
			s.groups = append(s.groups, p.group(item, cat, used))
		}
		return s
	}
	p.fail(n, "a search identifier must be a map of fields or a list")
	return search{}
}

// keywords are substrings of any field, as they would be of the raw log line
// Sigma assumes.
func (p *docParser) keywords(list *yaml.Node) []valueMatcher {
	var out []valueMatcher
	for _, item := range list.Content {
		if item.Kind != yaml.ScalarNode {
			p.fail(item, "a keyword list cannot mix keywords and field maps")
		}
		out = append(out, p.value(item, "contains", nil, false, "")...)
	}
	return out
}

func (p *docParser) group(n *yaml.Node, cat category, used map[string]bool) []fieldMatcher {
	var out []fieldMatcher
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		parts := strings.Split(k.Value, "|")
		field := parts[0]
		if field == "" {
			p.fail(k, "the only modifier for keywords is |all, alone in its search identifier; otherwise name a field")
		}
		if !cat.has(field) {
			known := make([]string, 0, len(cat.fields))
			for f := range cat.fields {
				known = append(known, f)
			}
			sort.Strings(known)
			p.fail(k, "field %q is not in mustra's %s events; available: %s", field, cat.kind, strings.Join(known, ", "))
		}
		used[field] = true
		fm := fieldMatcher{field: field}
		mods := parts[1:]
		for _, m := range mods {
			if m == "all" {
				fm.all = true
			}
		}
		fm.values = p.values(v, mods, true, k)
		fm.pins = pinned(cat, field, mods, v)
		out = append(out, fm)
	}
	if len(out) == 0 {
		p.fail(n, "an empty field map matches everything; refuse rather than guess")
	}
	return out
}

var knownMods = map[string]bool{
	"contains": true, "startswith": true, "endswith": true, "all": true, "re": true, "i": true, "m": true, "s": true,
	"cased": true, "base64": true, "base64offset": true, "wide": true, "utf16le": true, "utf16be": true, "utf16": true,
	"windash": true, "cidr": true, "gt": true, "gte": true, "lt": true, "lte": true, "exists": true,
}

// values compiles a value or list of values under the given modifiers.
func (p *docParser) values(n *yaml.Node, mods []string, isField bool, keyNode *yaml.Node) []valueMatcher {
	col := keyNode.Column
	compare := ""
	var transforms []string
	cased, reFlags := false, ""
	for _, m := range mods {
		mcol := col + strings.Index(keyNode.Value, "|"+m) + 1
		if !knownMods[m] {
			p.failAt(keyNode.Line, mcol, "modifier %q is not supported", m)
		}
		switch m {
		case "contains", "startswith", "endswith", "re", "cidr", "gt", "gte", "lt", "lte", "exists":
			if compare != "" {
				p.failAt(keyNode.Line, mcol, "modifiers %s and %s cannot be combined", compare, m)
			}
			compare = m
		case "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16", "windash":
			if compare != "" {
				p.failAt(keyNode.Line, mcol, "%s must come before %s", m, compare)
			}
			transforms = append(transforms, m)
		case "cased":
			cased = true
		case "i", "m", "s":
			reFlags += m
		}
	}
	if reFlags != "" && compare != "re" {
		p.fail(keyNode, "the i, m and s modifiers only apply to re")
	}
	for i, t := range transforms {
		if (t == "wide" || t == "utf16le" || t == "utf16be" || t == "utf16") &&
			(i+1 >= len(transforms) || !strings.HasPrefix(transforms[i+1], "base64")) {
			p.fail(keyNode, "%s is only supported directly before base64 or base64offset", t)
		}
	}
	if len(transforms) > 0 && (compare == "re" || compare == "cidr" || strings.HasPrefix(compare, "g") || strings.HasPrefix(compare, "l") || compare == "exists") {
		p.fail(keyNode, "%s cannot follow a value transformation", compare)
	}

	var items []*yaml.Node
	if n.Kind == yaml.SequenceNode {
		items = n.Content
		if len(items) == 0 {
			p.fail(n, "an empty list matches nothing")
		}
	} else {
		items = []*yaml.Node{n}
	}
	var out []valueMatcher
	for _, item := range items {
		if item.Kind != yaml.ScalarNode {
			p.fail(item, "a value must be a string, number, boolean or null")
		}
		out = append(out, p.value(item, compare, transforms, cased, reFlags)...)
	}
	return out
}

func (p *docParser) value(n *yaml.Node, compare string, transforms []string, cased bool, reFlags string) []valueMatcher {
	isNull := n.Tag == "!!null"
	raw := n.Value
	switch compare {
	case "exists":
		want, err := strconv.ParseBool(raw)
		if err != nil {
			p.fail(n, "exists takes true or false")
		}
		return []valueMatcher{func(_ string, present bool) bool { return present == want }}
	case "re":
		// Case-sensitive unless |i, as in Sigma; |cased changes nothing.
		flags := reFlags
		src := raw
		if flags != "" {
			src = "(?" + flags + ")" + raw
		}
		re, err := regexp.Compile(src)
		if err != nil {
			p.fail(n, "regular expression: %s (Go RE2 syntax: no backreferences or lookaround)", strings.TrimPrefix(err.Error(), "error parsing regexp: "))
		}
		return []valueMatcher{func(v string, present bool) bool { return present && re.MatchString(v) }}
	case "cidr":
		pfx, err := netip.ParsePrefix(raw)
		if err != nil {
			p.fail(n, "%q is not a CIDR range", raw)
		}
		return []valueMatcher{func(v string, present bool) bool {
			a, err := netip.ParseAddr(strings.Trim(v, "[]"))
			return present && err == nil && pfx.Contains(a.Unmap())
		}}
	case "gt", "gte", "lt", "lte":
		want, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(want) {
			p.fail(n, "%s needs a number", compare)
		}
		return []valueMatcher{func(v string, present bool) bool {
			got, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
			if !present || err != nil {
				return false
			}
			switch compare {
			case "gt":
				return got > want
			case "gte":
				return got >= want
			case "lt":
				return got < want
			}
			return got <= want
		}}
	}
	if isNull {
		if compare != "" || len(transforms) > 0 {
			p.fail(n, "null cannot take modifiers")
		}
		return []valueMatcher{func(_ string, present bool) bool { return !present }}
	}
	// Transformations turn one value into one or more literal strings;
	// wildcards survive only windash, as in pySigma.
	variants := []string{raw}
	literal := false
	for i := 0; i < len(transforms); i++ {
		switch t := transforms[i]; t {
		case "windash":
			var next []string
			for _, v := range variants {
				next = append(next, windash(v)...)
			}
			variants = next
		case "wide", "utf16le", "utf16be", "utf16":
			for j, v := range variants {
				variants[j] = encodeUTF16(unescapeWildcards(v), t)
			}
			literal = true
		case "base64":
			for j, v := range variants {
				if !literal {
					v = unescapeWildcards(v)
				}
				variants[j] = base64.StdEncoding.EncodeToString([]byte(v))
			}
			literal = true
		case "base64offset":
			var next []string
			for _, v := range variants {
				if !literal {
					v = unescapeWildcards(v)
				}
				next = append(next, base64Offsets(v)...)
			}
			variants = next
			literal = true
		}
	}
	var out []valueMatcher
	for _, v := range variants {
		out = append(out, globMatcher(v, compare, cased, literal))
	}
	return out
}

func unescapeWildcards(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && (s[i+1] == '*' || s[i+1] == '?' || s[i+1] == '\\') {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var dashAtWord = regexp.MustCompile(`(^|\s)-`)

// windash expands a leading dash on each word to the forms Windows
// command lines accept: -, /, and the en, em and horizontal-bar dashes.
func windash(v string) []string {
	if !dashAtWord.MatchString(v) {
		return []string{v}
	}
	var out []string
	for _, d := range []string{"-", "/", "\u2013", "\u2014", "\u2015"} {
		out = append(out, dashAtWord.ReplaceAllString(v, "${1}"+d))
	}
	return out
}

func encodeUTF16(s, kind string) string {
	units := utf16.Encode([]rune(s))
	var b []byte
	if kind == "utf16" {
		b = append(b, 0xFF, 0xFE)
	}
	for _, u := range units {
		if kind == "utf16be" {
			b = append(b, byte(u>>8), byte(u))
		} else {
			b = append(b, byte(u), byte(u>>8))
		}
	}
	return string(b)
}

// base64Offsets is pySigma's base64offset: the three encodings of the
// value at each alignment, trimmed to the characters that do not depend
// on the bytes around it.
func base64Offsets(v string) []string {
	var out []string
	start := []int{0, 2, 3}
	for i := 0; i < 3; i++ {
		enc := base64.StdEncoding.EncodeToString([]byte(strings.Repeat(" ", i) + v))
		end := len(enc)
		switch (len(v) + i) % 3 {
		case 1:
			end -= 3
		case 2:
			end -= 2
		}
		if start[i] < end {
			out = append(out, enc[start[i]:end])
		}
	}
	return out
}

// globMatcher compiles one string value: Sigma's * and ? wildcards with
// \ escapes, wrapped as the comparison modifier asks.
func globMatcher(v, compare string, cased, literal bool) valueMatcher {
	var pieces []string // literal pieces between wildcards, or "*" / "?"
	if literal {
		pieces = []string{v}
	} else {
		var cur strings.Builder
		for i := 0; i < len(v); i++ {
			c := v[i]
			switch {
			case c == '\\' && i+1 < len(v) && (v[i+1] == '*' || v[i+1] == '?' || v[i+1] == '\\'):
				cur.WriteByte(v[i+1])
				i++
			case c == '*' || c == '?':
				if cur.Len() > 0 {
					pieces = append(pieces, "="+cur.String())
					cur.Reset()
				}
				pieces = append(pieces, string(c))
			default:
				cur.WriteByte(c)
			}
		}
		if cur.Len() > 0 || len(pieces) == 0 {
			pieces = append(pieces, "="+cur.String())
		}
		// no wildcard at all: one literal
		if len(pieces) == 1 && strings.HasPrefix(pieces[0], "=") {
			pieces = []string{pieces[0][1:]}
			literal = true
		}
	}
	fold := func(s string) string {
		if cased {
			return s
		}
		return strings.ToLower(s)
	}
	if literal {
		want := fold(pieces[0])
		switch compare {
		case "contains":
			return func(s string, present bool) bool { return present && strings.Contains(fold(s), want) }
		case "startswith":
			return func(s string, present bool) bool { return present && strings.HasPrefix(fold(s), want) }
		case "endswith":
			return func(s string, present bool) bool { return present && strings.HasSuffix(fold(s), want) }
		}
		return func(s string, present bool) bool { return present && fold(s) == want }
	}
	var re strings.Builder
	if !cased {
		re.WriteString("(?i)")
	}
	re.WriteString("(?s)^")
	if compare == "contains" || compare == "endswith" {
		re.WriteString(".*")
	}
	for _, pc := range pieces {
		switch pc {
		case "*":
			re.WriteString(".*")
		case "?":
			re.WriteString(".")
		default:
			re.WriteString(regexp.QuoteMeta(pc[1:]))
		}
	}
	if compare == "contains" || compare == "startswith" {
		re.WriteString(".*")
	}
	re.WriteString("$")
	compiled := regexp.MustCompile(re.String())
	return func(s string, present bool) bool { return present && compiled.MatchString(s) }
}

// --- conditions ------------------------------------------------------------

type cnode interface {
	eval(map[string]search, map[string]string) bool
	pins(map[string]search) ([]string, bool) // see logs.go
}

type cRef struct{ name string }

func (c *cRef) eval(s map[string]search, f map[string]string) bool { return s[c.name].eval(f) }

type cNot struct{ x cnode }

func (c *cNot) eval(s map[string]search, f map[string]string) bool { return !c.x.eval(s, f) }

type cAnd struct{ xs []cnode }

func (c *cAnd) eval(s map[string]search, f map[string]string) bool {
	for _, x := range c.xs {
		if !x.eval(s, f) {
			return false
		}
	}
	return true
}

type cOr struct{ xs []cnode }

func (c *cOr) eval(s map[string]search, f map[string]string) bool {
	for _, x := range c.xs {
		if x.eval(s, f) {
			return true
		}
	}
	return false
}

type cOf struct {
	n     int // 0 means all
	names []string
}

func (c *cOf) eval(s map[string]search, f map[string]string) bool {
	hits := 0
	for _, name := range c.names {
		if s[name].eval(f) {
			hits++
			if c.n > 0 && hits >= c.n {
				return true
			}
		}
	}
	return c.n == 0 && hits == len(c.names)
}

type ctok struct {
	text string
	col  int // 0-based offset in the condition string
}

var condTok = regexp.MustCompile(`\(|\)|\||[^\s()|]+`)

type condParser struct {
	p        *docParser
	n        *yaml.Node
	toks     []ctok
	i        int
	depth    int
	searches map[string]search
}

// maxCondDepth bounds nesting, which the parser and the evaluation follow by
// recursion.
const maxCondDepth = 100

func (p *docParser) condition(n *yaml.Node, searches map[string]search, cat category) (cnode, *Count) {
	if n.Kind != yaml.ScalarNode || strings.TrimSpace(n.Value) == "" {
		p.fail(n, "condition must be a non-empty string")
	}
	cp := &condParser{p: p, n: n, searches: searches}
	for _, loc := range condTok.FindAllStringIndex(n.Value, -1) {
		cp.toks = append(cp.toks, ctok{n.Value[loc[0]:loc[1]], loc[0]})
	}
	x := cp.or()
	if cp.i < len(cp.toks) {
		if t := cp.toks[cp.i]; t.text == "|" {
			return x, cp.aggregation(t, cat)
		}
		cp.failTok(cp.toks[cp.i], "unexpected %q", cp.toks[cp.i].text)
	}
	return x, nil
}

func (cp *condParser) failTok(t ctok, format string, args ...any) {
	col := cp.n.Column + t.col
	if cp.n.Style == yaml.DoubleQuotedStyle || cp.n.Style == yaml.SingleQuotedStyle {
		col++
	}
	cp.p.failAt(cp.n.Line, col, format, args...)
}

func (cp *condParser) peek() (ctok, bool) {
	if cp.i < len(cp.toks) {
		return cp.toks[cp.i], true
	}
	return ctok{}, false
}

func (cp *condParser) isWord(w string) bool {
	t, ok := cp.peek()
	return ok && strings.EqualFold(t.text, w)
}

func (cp *condParser) or() cnode {
	xs := []cnode{cp.and()}
	for cp.isWord("or") {
		cp.i++
		xs = append(xs, cp.and())
	}
	if len(xs) == 1 {
		return xs[0]
	}
	return &cOr{xs: xs}
}

func (cp *condParser) and() cnode {
	xs := []cnode{cp.not()}
	for cp.isWord("and") {
		cp.i++
		xs = append(xs, cp.not())
	}
	if len(xs) == 1 {
		return xs[0]
	}
	return &cAnd{xs: xs}
}

func (cp *condParser) not() cnode {
	if cp.isWord("not") {
		cp.enter(cp.toks[cp.i])
		defer cp.leave()
		cp.i++
		return &cNot{x: cp.not()}
	}
	return cp.primary()
}

func (cp *condParser) enter(t ctok) {
	if cp.depth++; cp.depth > maxCondDepth {
		cp.failTok(t, "the condition is nested more than %d deep", maxCondDepth)
	}
}

func (cp *condParser) leave() { cp.depth-- }

func (cp *condParser) primary() cnode {
	t, ok := cp.peek()
	if !ok {
		end := ctok{col: len(cp.n.Value)}
		cp.failTok(end, "condition ends early")
	}
	cp.i++
	switch {
	case t.text == "|":
		cp.failTok(t, "a count needs a condition in front of it that says which events to count")
	case t.text == "(":
		cp.enter(t)
		defer cp.leave()
		x := cp.or()
		c, ok := cp.peek()
		if ok && c.text == "|" {
			cp.failTok(c, "a count belongs after the whole condition, outside parentheses")
		}
		if !ok || c.text != ")" {
			cp.failTok(t, "unbalanced parenthesis")
		}
		cp.i++
		return x
	case t.text == ")":
		cp.failTok(t, "unexpected )")
	case strings.EqualFold(t.text, "and") || strings.EqualFold(t.text, "or"):
		cp.failTok(t, "%s needs something on its left", t.text)
	}
	if cp.isWord("of") {
		var n int
		switch {
		case strings.EqualFold(t.text, "all"):
			n = 0
		case strings.EqualFold(t.text, "any"):
			n = 1
		default:
			v, err := strconv.Atoi(t.text)
			if err != nil || v < 1 {
				cp.failTok(t, "expected 1, all or a count before \"of\", found %q", t.text)
			}
			n = v
		}
		cp.i++
		target, ok := cp.peek()
		if !ok {
			cp.failTok(t, "expected a search identifier or \"them\" after \"of\"")
		}
		cp.i++
		var names []string
		if strings.EqualFold(target.text, "them") {
			for name := range cp.searches {
				if !strings.HasPrefix(name, "_") {
					names = append(names, name)
				}
			}
		} else {
			pattern := target.text
			for name := range cp.searches {
				if ok, _ := matchName(pattern, name); ok {
					names = append(names, name)
				}
			}
		}
		if len(names) == 0 {
			cp.failTok(target, "%q matches no search identifier", target.text)
		}
		sort.Strings(names)
		return &cOf{n: n, names: names}
	}
	if strings.ContainsAny(t.text, "*?") {
		cp.failTok(t, "a wildcard identifier needs \"1 of\" or \"all of\" in front")
	}
	if _, ok := cp.searches[t.text]; !ok {
		cp.failTok(t, "%q is not a search identifier in this rule's detection", t.text)
	}
	return &cRef{name: t.text}
}

func matchName(pattern, name string) (bool, error) {
	re := "^" + strings.ReplaceAll(strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, ".*"), `\?`, ".") + "$"
	return regexp.MatchString(re, name)
}
