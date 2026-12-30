package sigma

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/gob"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Counter remembers the events that rules with a Count are waiting on.
//
// It counts by the time in the event, not of its arrival: agents send what
// they could not deliver later, in one go. An event it has seen is known
// again by its time and fields and not counted twice, since the broker
// delivers at least once. What it keeps is bounded for each rule and in
// all; when that is not enough, the groups that have been quiet longest are
// forgotten, and Forgotten says so.
type Counter struct {
	mu        sync.Mutex
	rules     map[string]*counted
	total     int
	forgotten int64
	now       func() time.Time

	maxPerRule, maxTotal, maxGroup int
}

const (
	defaultPerRule = 20000
	defaultTotal   = 400000
	// defaultGroup is more than MaxCount, so a count is reached before its
	// group is cut.
	defaultGroup = 2 * MaxCount
	// idleGroup is how long a group is kept without a new event; an endpoint
	// that was away for less still continues its count.
	idleGroup = 24 * time.Hour
	clockSkew = 5 * time.Minute
	// temporalSlack is how long at least an event is kept for others that
	// come late: those of a temporal rule come from different recorders,
	// each with its own delay.
	temporalSlack = 15 * time.Minute
)

type counted struct {
	count  Count
	rule   *Rule
	sum    [sha256.Size]byte // of the rule's source
	groups map[[16]byte]*group
	n      int // entries in all groups
	dirty  bool
	swept  time.Time
	// inner has, for each rule of a correlation that counts itself, that
	// count; nil for the others. It is empty when there is none.
	inner []*counted
}

func newCounted(r *Rule, sum [sha256.Size]byte) *counted {
	c := &counted{count: *r.Count, rule: r, sum: sum, groups: map[[16]byte]*group{}, dirty: true}
	if slices.ContainsFunc(r.parts, func(p *Rule) bool { return p.Count != nil }) {
		c.inner = make([]*counted, len(r.parts))
		for i, p := range r.parts {
			if p.Count != nil {
				c.inner[i] = newCounted(p, sum)
			}
		}
	}
	return c
}

// each visits the count and those within it.
func (c *counted) each(visit func(*counted)) {
	visit(c)
	for _, in := range c.inner {
		if in != nil {
			in.each(visit)
		}
	}
}

// group is one endpoint (all of them, for a count over the fleet) and set of
// "by" values. E is sorted by At, and of a temporal rule by Part among events
// of one time.
type group struct {
	E     []entry
	Floor int64 // events up to here have been dropped, or are too old
	Seen  int64 // when the last event arrived, by the server's clock
}

// entry is an event, or with Count.Field, the last event with one value.
type entry struct {
	At   int64  // microseconds
	Key  uint64 // which event, or which value
	N    int32  // how many alike the event stands for
	Used bool   // part of a count already reported
	Part uint8  // which rule of a temporal correlation it matched
	V    string // the endpoint, of a count over all of them
}

// NewCounter returns an empty Counter.
func NewCounter() *Counter {
	return &Counter{rules: map[string]*counted{}, now: time.Now,
		maxPerRule: defaultPerRule, maxTotal: defaultTotal, maxGroup: defaultGroup}
}

// SetRules says which rules to count for, by an ID of the caller's. A rule
// whose source changed starts over.
func (c *Counter) SetRules(rules map[string]*Rule) {
	c.mu.Lock()
	defer c.mu.Unlock()
	next := map[string]*counted{}
	for id, r := range rules {
		if r.Count == nil {
			continue
		}
		sum := sha256.Sum256([]byte(r.Source))
		if old := c.rules[id]; old != nil && old.sum == sum {
			next[id] = old
			continue
		}
		next[id] = newCounted(r, sum)
	}
	c.rules = next
	c.total = 0
	for _, r := range next {
		r.each(func(r *counted) { c.total += r.n })
	}
}

// Hit is a count that was reached.
type Hit struct {
	// Count is how many events, different values or, for a temporal
	// correlation, different rules were in the window.
	Count int
	// First and Last are the times of the first and last of them.
	First, Last time.Time
	// By are the values of Count.By that the events share.
	By []string
	// Endpoints are the ones the events came from, first to last, of a count
	// over all of them.
	Endpoints []string
	// Rules says when each rule of a temporal correlation matched, first
	// to last.
	Rules []RuleTime

	group *group
	also  *Hit // in another group, by the same event
	// inner are the hits of rules that count themselves which the same event
	// completed on the way to this one.
	inner []*Hit
}

// RuleTime is when a rule matched.
type RuleTime struct {
	Rule string    `json:"rule"`
	At   time.Time `json:"at"`
}

// Add counts an event that the rule matches, and returns a Hit if that makes
// the count full. The events of a Hit are not counted again, so the next one
// takes as many new events.
func (c *Counter) Add(id, endpoint string, ev Event, at time.Time, n int) *Hit {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.rules[id]
	if r == nil {
		return nil
	}
	now := c.now()
	if at.IsZero() {
		at = now
	}
	r.dirty = true
	return c.add(r, endpoint, ev, at.UnixMicro(), n, now)
}

func (c *Counter) add(r *counted, endpoint string, ev Event, at int64, n int, now time.Time) *Hit {
	if r.inner != nil {
		return c.addNested(r, endpoint, ev, at, n, now)
	}
	e, ok := r.entry(endpoint, ev.Fields, at, n, func() uint64 { return eventKey(ev, at) })
	if !ok {
		return nil
	}
	if r.count.Fleet && !r.count.Endpoints {
		endpoint = ""
	}
	if len(r.count.Rules) > 0 {
		return c.addTemporal(r, endpoint, ev, e, now)
	}
	part := 0
	if r.count.aliases != nil {
		part = max(slices.IndexFunc(r.rule.parts, func(p *Rule) bool { return p.Match(ev) }), 0)
	}
	by := r.count.values(part, ev.Fields)
	if r.count.Endpoints {
		endpoint = "" // one group for all of them
	}
	hit := c.addTo(r, groupKey(endpoint, by), now, e)
	if hit != nil {
		hit.By = by
	}
	return hit
}

// entry is what the count remembers of an event with these fields, which is
// nothing if it has no value to count.
func (r *counted) entry(endpoint string, fields map[string]string, at int64, n int, key func() uint64) (entry, bool) {
	e := entry{At: at, N: int32(min(max(n, 1), MaxCount))}
	if r.count.Endpoints {
		e.Key, e.N, e.V = hash64(endpoint), 1, endpoint
	} else if r.count.Field != "" {
		v := fields[r.count.Field]
		if v == "" {
			return e, false
		}
		e.Key, e.N = hash64(strings.ToLower(v)), 1
	} else {
		e.Key = key()
	}
	if r.count.Fleet && !r.count.Endpoints {
		if e.V = endpoint; r.count.Field == "" {
			e.Key = hash64(fmt.Sprintf("%s\x00%d", endpoint, e.Key)) // the same can happen on two at once
		}
	}
	return e, true
}

// addNested adds an event to a correlation of rules some of which count
// themselves. For each of those the event is first added to that count, and
// what happened for this one is that the count was reached, at the time of its
// last event and with the values its events share.
func (c *Counter) addNested(r *counted, endpoint string, ev Event, at int64, n int, now time.Time) *Hit {
	type target struct {
		key [16]byte
		at  int64
	}
	groups := map[target][]entry{}
	bys := map[target][]string{}
	var order []target
	temporal := len(r.count.Rules) > 0
	place := func(part int, fields map[string]string, at int64, n int, key uint64) {
		e, ok := r.entry(endpoint, fields, at, n, func() uint64 { return key })
		by := r.count.values(part, fields)
		if !ok || temporal && slices.Contains(by, "") {
			return
		}
		if temporal {
			e.N, e.Part = 1, uint8(part)
		}
		in := endpoint
		if r.count.Fleet || r.count.Endpoints {
			in = ""
		}
		k := target{groupKey(in, by), at}
		if _, there := groups[k]; !there {
			order, bys[k] = append(order, k), by
		}
		groups[k] = append(groups[k], e)
	}
	raw := eventKey(ev, at)
	var inner []*Hit
	single := false
	for i, p := range r.rule.parts {
		if !p.Match(ev) {
			continue
		}
		if r.inner[i] == nil {
			// An event is counted once, however many rules it matches.
			if temporal || !single {
				place(i, ev.Fields, at, n, raw)
			}
			single = true
			continue
		}
		for h := c.add(r.inner[i], endpoint, ev, at, n, now); h != nil; h = h.also {
			inner = append(inner, h)
			fields := map[string]string{}
			for j, f := range r.inner[i].count.By {
				fields[f] = h.By[j]
			}
			key := raw
			if !temporal {
				// Two counts reached by one event are two matches.
				key = hash64(fmt.Sprintf("%d\x00%d\x00%q", raw, i, h.By))
			}
			place(i, fields, h.Last.UnixMicro(), 1, key)
		}
	}
	var first, last *Hit
	for _, k := range order {
		h := c.addTo(r, k.key, now, groups[k]...)
		if h == nil {
			continue
		}
		h.By = bys[k]
		if first == nil {
			first, h.inner = h, inner
		} else {
			last.also = h
		}
		last = h
	}
	return first
}

// addTemporal adds an event once for each rule of the correlation that it
// matches. With aliases these can be in different groups, and it can then
// complete more than one; that is one Hit all the same.
func (c *Counter) addTemporal(r *counted, endpoint string, ev Event, e entry, now time.Time) *Hit {
	e.N = 1
	type target struct {
		by      []string
		entries []entry
	}
	groups := map[[16]byte]*target{}
	var order [][16]byte
	for i, p := range r.rule.parts {
		if !p.Match(ev) {
			continue
		}
		by := r.count.values(i, ev.Fields)
		if slices.Contains(by, "") {
			continue // two events that both lack a value have nothing in common
		}
		k := groupKey(endpoint, by)
		if groups[k] == nil {
			groups[k] = &target{by: by}
			order = append(order, k)
		}
		e.Part = uint8(i)
		groups[k].entries = append(groups[k].entries, e)
	}
	var first, last *Hit
	for _, k := range order {
		h := c.addTo(r, k, now, groups[k].entries...)
		if h == nil {
			continue
		}
		h.By = groups[k].by
		if first == nil {
			first = h
		} else {
			last.also = h
		}
		last = h
	}
	return first
}

// addTo adds entries of one time to a group.
func (c *Counter) addTo(r *counted, gk [16]byte, now time.Time, es ...entry) *Hit {
	at := es[0].At
	g := r.groups[gk]
	if g == nil {
		g = &group{Floor: -1 << 62}
		r.groups[gk] = g
	}
	g.Seen = now.UnixMicro()
	// A clock that was set back would leave everything after it too old.
	if ahead := now.Add(clockSkew).UnixMicro(); len(g.E) > 0 && g.E[len(g.E)-1].At > ahead && at <= g.Floor {
		c.cut(r, g, len(g.E))
		g.Floor = -1 << 62
	}
	if at <= g.Floor {
		return nil
	}
	for _, e := range es {
		c.insert(r, g, e)
	}

	// Twice the window is kept, so that an event that comes late still finds
	// the ones it belongs with.
	window := r.count.Window.Microseconds()
	keep := 2 * window
	if len(r.count.Rules) > 0 {
		keep = window + max(window, temporalSlack.Microseconds())
	}
	if oldest := g.E[len(g.E)-1].At - keep; oldest > g.Floor {
		c.cut(r, g, sort.Search(len(g.E), func(i int) bool { return g.E[i].At > oldest }))
		g.Floor = oldest
	}
	var hit *Hit
	switch {
	case r.count.Ordered:
		hit = g.inOrder(at, window, r.count.Rules)
	case len(r.count.Rules) > 0:
		hit = g.together(at, window, r.count.Min, r.count.Rules)
	default:
		hit = g.reached(at, window, r.count.Min)
	}
	if len(g.E) > c.maxGroup && len(r.count.Rules) > 0 {
		c.thin(r, g)
	}
	if len(g.E) > c.maxGroup {
		drop := len(g.E) - c.maxGroup/2
		for drop < len(g.E) && g.E[drop].At == g.E[drop-1].At {
			drop++
		}
		g.Floor = g.E[drop-1].At
		c.cut(r, g, drop)
	}
	c.bound(r, g, now)
	return hit
}

// thin keeps the first and the last of many events in a row that matched the
// same rule: those between make no difference to which rules are near each
// other, and must not push out the one event of another rule.
func (c *Counter) thin(r *counted, g *group) {
	before := len(g.E)
	kept := g.E[:0:0]
	for i, e := range g.E {
		if i > 0 && i+1 < len(g.E) {
			a, b := g.E[i-1], g.E[i+1]
			if a.Part == e.Part && b.Part == e.Part && a.Used == e.Used && b.Used == e.Used {
				continue
			}
		}
		kept = append(kept, e)
	}
	g.E = kept
	r.n -= before - len(kept)
	c.total -= before - len(kept)
}

// insert puts e in its place, unless it is there already.
func (c *Counter) insert(r *counted, g *group, e entry) {
	if r.count.Field != "" {
		// Only the last event with a value matters for windows to come.
		if i := slices.IndexFunc(g.E, func(o entry) bool { return o.Key == e.Key }); i >= 0 {
			if g.E[i].At >= e.At {
				return
			}
			c.remove(r, g, i)
		}
	}
	i := sort.Search(len(g.E), func(i int) bool {
		return g.E[i].At > e.At || g.E[i].At == e.At && g.E[i].Part >= e.Part
	})
	for ; i < len(g.E) && g.E[i].At == e.At && g.E[i].Part == e.Part; i++ {
		if g.E[i].Key == e.Key {
			return
		}
	}
	g.E = slices.Insert(g.E, i, e)
	r.n++
	c.total++
}

func (c *Counter) remove(r *counted, g *group, i int) {
	g.E = slices.Delete(g.E, i, i+1)
	r.n--
	c.total--
}

// cut forgets the first n entries.
func (c *Counter) cut(r *counted, g *group, n int) {
	g.E = slices.Delete(g.E, 0, n)
	r.n -= n
	c.total -= n
}

// reached looks for a window with the event at t in it that holds enough,
// and marks what it holds as used.
func (g *group) reached(t, window int64, need int) *Hit {
	lo := sort.Search(len(g.E), func(i int) bool { return g.E[i].At >= t-window })
	sum := 0
	for hi := lo; hi < len(g.E) && g.E[hi].At <= t+window; hi++ {
		if g.E[hi].Used {
			continue
		}
		sum += int(g.E[hi].N)
		for g.E[hi].At-g.E[lo].At > window {
			if !g.E[lo].Used {
				sum -= int(g.E[lo].N)
			}
			lo++
		}
		if sum < need || g.E[hi].At < t {
			continue
		}
		h := &Hit{Count: sum, group: g, Last: time.UnixMicro(g.E[hi].At).UTC()}
		for i := lo; i <= hi; i++ {
			if g.E[i].Used {
				continue
			}
			if h.First.IsZero() {
				h.First = time.UnixMicro(g.E[i].At).UTC()
			}
			g.E[i].Used = true
			h.from(g.E[i].V)
		}
		return h
	}
	return nil
}

// from notes an endpoint that events of the hit came from.
func (h *Hit) from(endpoint string) {
	if endpoint != "" && !slices.Contains(h.Endpoints, endpoint) {
		h.Endpoints = append(h.Endpoints, endpoint)
	}
}

// together looks for a window with the event at t in it that has events of
// need different rules.
func (g *group) together(t, window int64, need int, rules []string) *Hit {
	lo := sort.Search(len(g.E), func(i int) bool { return g.E[i].At >= t-window })
	var seen [maxParts]int
	different := 0
	for hi := lo; hi < len(g.E) && g.E[hi].At <= t+window; hi++ {
		if g.E[hi].Used {
			continue
		}
		if seen[g.E[hi].Part]++; seen[g.E[hi].Part] == 1 {
			different++
		}
		for g.E[hi].At-g.E[lo].At > window {
			if !g.E[lo].Used {
				if seen[g.E[lo].Part]--; seen[g.E[lo].Part] == 0 {
					different--
				}
			}
			lo++
		}
		if different < need || g.E[hi].At < t {
			continue
		}
		var last [maxParts]int64
		var parts []int
		first := g.E[hi].At
		for i := hi; i >= lo; i-- {
			if e := g.E[i]; !e.Used {
				if !slices.Contains(parts, int(e.Part)) {
					parts, last[e.Part] = append(parts, int(e.Part)), e.At
				}
				first = e.At
			}
		}
		slices.Reverse(parts)
		return g.use(first, g.E[hi].At, last[:], parts, rules)
	}
	return nil
}

// step is how far a sequence of rules has got: the times of its events, up
// to the rule it is kept for, and which event was the last.
type step struct {
	at  [maxParts]int64
	key uint64
	ok  bool
}

// inOrder looks for different events that matched the rules one after
// another within the window, the event at t among them. Events of the same
// time can be in either order.
func (g *group) inOrder(t, window int64, rules []string) *Hit {
	// For each rule, the sequence up to it that started last. The second is
	// the best that ends in another event: one event can match two rules,
	// but not be two steps in a row.
	var best, other [maxParts]step
	end := len(rules) - 1
	for i := sort.Search(len(g.E), func(i int) bool { return g.E[i].At >= t-window }); i < len(g.E) && g.E[i].At <= t+window; i++ {
		e := g.E[i]
		if e.Used {
			continue
		}
		p := int(e.Part)
		next := step{key: e.Key, ok: true}
		if p > 0 {
			from := &best[p-1]
			if from.key == e.Key {
				from = &other[p-1]
			}
			if !from.ok {
				continue
			}
			next.at = from.at
		}
		next.at[p] = e.At
		if p == end && e.At >= t && e.At-next.at[0] <= window {
			parts := make([]int, len(rules))
			for i := range parts {
				parts[i] = i
			}
			return g.use(next.at[0], e.At, next.at[:], parts, rules)
		}
		switch {
		case !best[p].ok || best[p].key == e.Key:
			best[p] = next
		case next.at[0] >= best[p].at[0]:
			best[p], other[p] = next, best[p]
		case !other[p].ok || next.at[0] >= other[p].at[0]:
			other[p] = next
		}
	}
	return nil
}

// use marks what lies between two times as reported.
func (g *group) use(first, last int64, at []int64, parts []int, rules []string) *Hit {
	h := &Hit{Count: len(parts), group: g, First: time.UnixMicro(first).UTC(), Last: time.UnixMicro(last).UTC()}
	for _, p := range parts {
		h.Rules = append(h.Rules, RuleTime{Rule: rules[p], At: time.UnixMicro(at[p]).UTC()})
	}
	for i := range g.E {
		if g.E[i].At >= first && g.E[i].At <= last {
			if !g.E[i].Used {
				h.from(g.E[i].V)
			}
			g.E[i].Used = true
		}
	}
	return h
}

// Undo takes a Hit back that could not be recorded: when the event that
// completed it is delivered again, it is reached again.
func (c *Counter) Undo(h *Hit) {
	c.mu.Lock()
	defer c.mu.Unlock()
	h.undo()
}

func (h *Hit) undo() {
	for ; h != nil; h = h.also {
		for _, in := range h.inner {
			in.undo()
		}
		for i := range h.group.E {
			if at := h.group.E[i].At; at >= h.First.UnixMicro() && at <= h.Last.UnixMicro() {
				h.group.E[i].Used = false
			}
		}
	}
}

// bound forgets groups that are idle, and more if there is too much.
func (c *Counter) bound(r *counted, keep *group, now time.Time) {
	over := func(r *counted) bool { return r.n > c.maxPerRule || len(r.groups) > c.maxPerRule }
	if now.Sub(r.swept) > time.Hour {
		r.swept = now
		oldest := now.Add(-max(idleGroup, 2*r.count.Window)).UnixMicro()
		for k, g := range r.groups {
			if g != keep && g.Seen < oldest {
				c.cut(r, g, len(g.E))
				delete(r.groups, k)
			}
		}
	}
	if over(r) {
		c.shrink(r, keep, c.maxPerRule*9/10)
	}
	if c.total > c.maxTotal {
		// The rule that holds most gives way.
		for _, o := range c.rules {
			o.each(func(o *counted) {
				if o.n > r.n {
					r = o
				}
			})
		}
		c.shrink(r, keep, r.n-c.maxTotal/10)
	}
}

func (c *Counter) shrink(r *counted, keep *group, to int) {
	type aged struct {
		k [16]byte
		g *group
	}
	all := make([]aged, 0, len(r.groups))
	for k, g := range r.groups {
		if g != keep {
			all = append(all, aged{k, g})
		}
	}
	slices.SortFunc(all, func(a, b aged) int { return int(min(max(a.g.Seen-b.g.Seen, -1), 1)) })
	for _, a := range all {
		if r.n <= to && len(r.groups) <= to {
			break
		}
		c.forgotten++
		c.cut(r, a.g, len(a.g.E))
		delete(r.groups, a.k)
	}
}

// Forgotten returns how many groups were dropped for want of room since it
// was last asked.
func (c *Counter) Forgotten() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.forgotten
	c.forgotten = 0
	return n
}

// savedCount is what Save writes for one rule.
type savedCount struct {
	Sum    [sha256.Size]byte
	Groups map[[16]byte]*group
	Inner  []savedCount // see counted.inner; without a Sum where there is none
}

func (c *counted) saved() savedCount {
	s := savedCount{Sum: c.sum, Groups: c.groups, Inner: make([]savedCount, len(c.inner))}
	for i, in := range c.inner {
		if in != nil {
			s.Inner[i] = in.saved()
		}
	}
	return s
}

// Save returns the state of the rules that changed since the last time, by
// ID.
func (c *Counter) Save() (map[string][]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string][]byte{}
	for id, r := range c.rules {
		if !r.dirty {
			continue
		}
		var b bytes.Buffer
		if err := gob.NewEncoder(&b).Encode(r.saved()); err != nil {
			return nil, fmt.Errorf("save the counts of rule %s: %w", id, err)
		}
		out[id] = b.Bytes()
		r.dirty = false
	}
	return out, nil
}

// Dirty has Save write the rule again, after what it returned was lost.
func (c *Counter) Dirty(id string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.rules[id]; r != nil {
		r.dirty = true
	}
}

// Restore takes back what Save wrote for a rule, unless the rule has changed
// since. It is for a Counter that has not counted anything yet.
func (c *Counter) Restore(id string, data []byte) error {
	var s savedCount
	if err := gob.NewDecoder(bytes.NewReader(data)).Decode(&s); err != nil {
		return fmt.Errorf("read the counts of rule %s: %w", id, err)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.rules[id]
	if r == nil || r.sum != s.Sum || s.Groups == nil {
		return nil
	}
	r.each(func(r *counted) { c.total -= r.n })
	r.restore(s)
	r.dirty = false
	r.each(func(r *counted) { c.total += r.n })
	return nil
}

func (r *counted) restore(s savedCount) {
	// An empty map comes back as none.
	if r.groups, r.n = s.Groups, 0; r.groups == nil {
		r.groups = map[[16]byte]*group{}
	}
	parts := uint8(max(len(r.count.Rules), 1))
	for k, g := range r.groups {
		if g == nil || slices.ContainsFunc(g.E, func(e entry) bool { return e.Part >= parts }) {
			delete(r.groups, k) // not written by this code; Part is an index
			continue
		}
		r.n += len(g.E)
	}
	for i, in := range r.inner {
		if in != nil && i < len(s.Inner) {
			in.restore(s.Inner[i])
		}
	}
}

func hash64(s string) uint64 {
	sum := sha256.Sum256([]byte(s))
	return binary.LittleEndian.Uint64(sum[:])
}

// eventKey tells an event from others: a second delivery has the same time
// to the microsecond and the same fields.
func eventKey(ev Event, at int64) uint64 {
	names := make([]string, 0, len(ev.Fields))
	for k := range ev.Fields {
		names = append(names, k)
	}
	slices.Sort(names)
	var b strings.Builder
	fmt.Fprintf(&b, "%s\x00%s\x00%d", ev.Kind, ev.Op, at)
	for _, k := range names {
		fmt.Fprintf(&b, "\x00%s\x00%s", k, ev.Fields[k])
	}
	return hash64(b.String())
}

// groupKey ignores case, as matching does.
func groupKey(endpoint string, by []string) (k [16]byte) {
	var b strings.Builder
	b.WriteString(endpoint)
	for _, v := range by {
		v = strings.ToLower(v)
		fmt.Fprintf(&b, "\x00%d\x00%s", len(v), v)
	}
	sum := sha256.Sum256([]byte(b.String()))
	copy(k[:], sum[:])
	return k
}
