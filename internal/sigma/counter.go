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
)

type counted struct {
	count  Count
	sum    [sha256.Size]byte // of the rule's source
	groups map[[16]byte]*group
	n      int // entries in all groups
	dirty  bool
	swept  time.Time
}

// group is one endpoint and set of "by" values. E is sorted by At.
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
		next[id] = &counted{count: *r.Count, sum: sum, groups: map[[16]byte]*group{}, dirty: true}
	}
	c.rules = next
	c.total = 0
	for _, r := range next {
		c.total += r.n
	}
}

// Hit is a count that was reached.
type Hit struct {
	// Count is how many events, or different values, were in the window.
	Count int
	// First and Last are the times of the first and last of them.
	First, Last time.Time

	group *group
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
	e := entry{At: at.UnixMicro(), N: int32(min(max(n, 1), MaxCount))}
	if r.count.Field != "" {
		v := ev.Fields[r.count.Field]
		if v == "" {
			return nil
		}
		e.Key, e.N = hash64(strings.ToLower(v)), 1
	} else {
		e.Key = eventKey(ev, e.At)
	}
	r.dirty = true
	gk := groupKey(endpoint, r.count.By, ev)
	g := r.groups[gk]
	if g == nil {
		g = &group{Floor: -1 << 62}
		r.groups[gk] = g
	}
	g.Seen = now.UnixMicro()
	// A clock that was set back would leave everything after it too old.
	if ahead := now.Add(clockSkew).UnixMicro(); len(g.E) > 0 && g.E[len(g.E)-1].At > ahead && e.At <= g.Floor {
		c.cut(r, g, len(g.E))
		g.Floor = -1 << 62
	}
	if e.At <= g.Floor {
		return nil
	}
	c.insert(r, g, e)

	// Twice the window is kept, so that an event that comes late still finds
	// the ones it belongs with.
	window := r.count.Window.Microseconds()
	if oldest := g.E[len(g.E)-1].At - 2*window; oldest > g.Floor {
		c.cut(r, g, sort.Search(len(g.E), func(i int) bool { return g.E[i].At > oldest }))
		g.Floor = oldest
	}
	hit := g.reached(e.At, window, r.count.Min)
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
	i := sort.Search(len(g.E), func(i int) bool { return g.E[i].At >= e.At })
	for ; i < len(g.E) && g.E[i].At == e.At; i++ {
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
		}
		return h
	}
	return nil
}

// Undo takes a Hit back that could not be recorded: when the event that
// completed it is delivered again, it is reached again.
func (c *Counter) Undo(h *Hit) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range h.group.E {
		if at := h.group.E[i].At; at >= h.First.UnixMicro() && at <= h.Last.UnixMicro() {
			h.group.E[i].Used = false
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
			if o.n > r.n {
				r = o
			}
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
		if err := gob.NewEncoder(&b).Encode(savedCount{Sum: r.sum, Groups: r.groups}); err != nil {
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
	c.total -= r.n
	r.groups, r.n, r.dirty = s.Groups, 0, false
	for _, g := range r.groups {
		r.n += len(g.E)
	}
	c.total += r.n
	return nil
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
func groupKey(endpoint string, by []string, ev Event) (k [16]byte) {
	var b strings.Builder
	b.WriteString(endpoint)
	for _, f := range by {
		v := strings.ToLower(ev.Fields[f])
		fmt.Fprintf(&b, "\x00%d\x00%s", len(v), v)
	}
	sum := sha256.Sum256([]byte(b.String()))
	copy(k[:], sum[:])
	return k
}
