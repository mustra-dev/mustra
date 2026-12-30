package sigma

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

// The aggregation of the first Sigma specification, on events mustra has.
const countRule = `title: Many reconnaissance commands
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith:
      - /id
      - /whoami
  timeframe: 5m
  condition: selection | count() by User > 3
level: high
`

// "Failed login" of the correlation specification, with a logsource mustra
// collects.
const correlationRules = `title: Outbound connection
id: 5638f7c0-ac70-491d-8465-2a65075e0d86
name: outbound
logsource:
  category: network_connection
detection:
  selection:
    Initiated: 'true'
  condition: selection
---
title: Many destinations
id: 0e95725d-7320-415d-80f7-004da920fc12
correlation:
  type: value_count
  rules:
    - 5638f7c0-ac70-491d-8465-2a65075e0d86
  group-by:
    - ComputerName
    - User
  timespan: 1d
  condition:
    field: DestinationIp
    gte: 100
level: high
`

func TestCountParsing(t *testing.T) {
	r := one(t, countRule)
	if c := r.Count; c == nil || c.Min != 4 || c.Window != 5*time.Minute || c.Field != "" || !slices.Equal(c.By, []string{"User"}) {
		t.Fatalf("%+v", r.Count)
	}
	if got := r.Count.String(); got != "at least 4 events within 5m on one endpoint with the same User" {
		t.Error(got)
	}
	if !slices.Equal(r.Fields, []string{"Image", "User"}) {
		t.Errorf("fields: %v", r.Fields)
	}
	r = one(t, strings.Replace(countRule, "count() by User > 3", "count(CommandLine) by ComputerName, User,ParentImage>=3", 1))
	if c := r.Count; c.Min != 3 || c.Field != "CommandLine" || !slices.Equal(c.By, []string{"User", "ParentImage"}) {
		t.Errorf("%+v", r.Count)
	}
}

func TestCorrelationParsing(t *testing.T) {
	r := one(t, correlationRules)
	if r.Title != "Many destinations" || r.Count.Min != 100 || r.Count.Window != 24*time.Hour || r.Count.Field != "DestinationIp" ||
		!slices.Equal(r.Count.By, []string{"User"}) || r.Logsource.Category != "network_connection" || !slices.Equal(r.Kinds(), []string{"network"}) {
		t.Fatalf("%+v %+v", r, r.Count)
	}
	if !r.Match(Event{Kind: "network", Fields: map[string]string{"Initiated": "true"}}) || r.Match(Event{Kind: "network", Fields: map[string]string{"Initiated": "false"}}) ||
		r.Match(Event{Kind: "process", Fields: map[string]string{"Initiated": "true"}}) {
		t.Error("the correlation does not match the events of its rule")
	}
	// Its source is complete, and gives the same rule again.
	if again := one(t, r.Source); again.Source != r.Source || again.Title != r.Title {
		t.Errorf("source:\n%s", r.Source)
	}

	// The other order, by name, with the rule standing alone as well.
	docs := strings.Split(correlationRules, "---\n")
	turned := strings.Replace(docs[1], "    - 5638f7c0-ac70-491d-8465-2a65075e0d86", "    - outbound", 1) + "generate: true\n---\n" + docs[0]
	rules, errs := Parse(turned)
	if len(errs) != 0 || len(rules) != 2 || rules[0].Title != "Many destinations" || rules[1].Title != "Outbound connection" || rules[1].Count != nil {
		t.Errorf("%d rules %v", len(rules), errs)
	}

	// Two streams in one count.
	r = one(t, `title: a
name: a
logsource: {category: process_creation}
detection: {s: {Image|endswith: /curl}, condition: s}
---
title: b
name: b
logsource: {category: network_connection}
detection: {s: {DestinationPort: 4444}, condition: s}
---
title: both
correlation:
  type: event_count
  rules: [a, b]
  group-by: [User]
  timespan: 90m
  condition: {gt: 1}
`)
	if !slices.Equal(r.Kinds(), []string{"process", "network"}) || r.Count.Min != 2 || r.Count.Window != 90*time.Minute || len(r.Parts()) != 2 {
		t.Errorf("%+v %+v", r, r.Count)
	}
}

func TestCountRefusals(t *testing.T) {
	agg := func(s string) string { return strings.Replace(countRule, "selection | count() by User > 3", s, 1) }
	cor := func(old, new string) string {
		if !strings.Contains(correlationRules, old) {
			t.Fatalf("no %q", old)
		}
		return strings.Replace(correlationRules, old, new, 1)
	}
	for _, c := range []struct {
		src       string
		line, col int
		msg       string
	}{
		{agg("selection | near selection"), 11, 26, "near is not supported"},
		{agg("selection | sum(ProcessId) > 3"), 11, 26, "aggregation \"sum\""},
		{agg("selection | count() < 3"), 11, 34, "only \"more than\""},
		{agg("selection | count() == 3"), 11, 34, "only \"more than\""},
		{agg("selection | count() > 5000"), 11, 36, "between 1 and 5000"},
		{agg("selection | count() > 99999999999999999999"), 11, 36, "not a whole number"},
		{agg("selection | count() >= 0"), 11, 37, "between 1 and 5000"},
		{agg("selection | count() by Hashes > 3"), 11, 37, "field \"Hashes\""},
		{agg("selection | count(ComputerName) by User, Computer > 3"), 11, 55, "only ever one"},
		{cor("field: DestinationIp", "field: Hostname"), 18, 7, "only ever one"},
		{agg("selection | count()"), 11, 33, "ends early"},
		{agg("selection | count() > 3 and selection"), 11, 38, "unexpected \"and\""},
		{agg("(selection | count() > 3)"), 11, 25, "outside parentheses"},
		{agg("'| count() > 3'"), 11, 15, "needs a condition in front"},
		{agg("not selection | count( > 3"), 11, 37, "field \">\""},
		{agg(strings.Repeat("(", 200) + "selection"), 11, 114, "nested more than"},
		{agg(strings.Repeat("not ", 200) + "selection"), 11, 414, "nested more than"},
		{strings.Replace(countRule, "5m", "1M", 1), 10, 14, "not a time span"},
		{strings.Replace(countRule, "5m", "8d", 1), 10, 14, "between 1s and 7d"},
		{strings.Replace(countRule, "5m", "0s", 1), 10, 14, "between 1s and 7d"},
		{strings.Replace(countRule, "condition: selection | count() by User > 3", "condition:\n    - selection | count() > 3\n    - selection", 1), 12, 7, "a list of conditions"},
		{cor("type: value_count", "type: temporal"), 22, 12, "temporal does not count the values"},
		{cor("type: value_count", "type: value_sum"), 14, 9, "correlation type \"value_sum\""},
		{cor("type: value_count", "type: event_count"), 22, 12, "use value_count"},
		{cor("    field: DestinationIp\n", ""), 22, 5, "needs the field"},
		{cor("gte: 100", "lte: 100"), 23, 5, "only \"more than\""},
		{cor("gte: 100", "eq: 100"), 23, 5, "only \"more than\""},
		{cor("gte: 100", "gte: 100\n    gt: 3"), 24, 5, "one of gt and gte"},
		{cor("    - User", "    - TargetUserName"), 19, 7, "field \"TargetUserName\""},
		{cor("    - 5638f7c0-ac70-491d-8465-2a65075e0d86", "    - other"), 16, 7, "no usable rule here"},
		{cor("  timespan: 1d", "  timespan: 1d\n  aliases: [x]"), 21, 12, "aliases must be"},
		{cor("  timespan: 1d\n", ""), 14, 3, "needs a timespan"},
		{cor("level: high", "detection: {a: {User: x}, condition: a}"), 24, 12, "no detection of its own"},
		{cor("Initiated: 'true'\n  condition: selection", "Initiated: 'true'\n  timeframe: 1m\n  condition: selection | count() > 3"), 23, 12, "does not count by any field"},
	} {
		_, errs := Parse(c.src)
		if len(errs) == 0 {
			t.Errorf("accepted:\n%s", c.src)
			continue
		}
		if e := errs[len(errs)-1]; e.Line != c.line || e.Col != c.col || !strings.Contains(e.Msg, c.msg) {
			t.Errorf("got line %d col %d: %s\nwant line %d col %d: …%s…\n%s", e.Line, e.Col, e.Msg, c.line, c.col, c.msg, c.src)
		}
	}
}

// counting is a Counter for one rule and a clock.
type counting struct {
	*Counter
	r     *Rule
	clock time.Time
}

func newCounting(t *testing.T, src string) *counting {
	c := &counting{Counter: NewCounter(), r: one(t, src), clock: time.Unix(1_800_000_000, 0)}
	c.now = func() time.Time { return c.clock }
	c.SetRules(map[string]*Rule{"r": c.r})
	return c
}

func (c *counting) run(endpoint, user string, pid int, at time.Duration) *Hit {
	ev := Event{Kind: "process", OS: "linux", Fields: map[string]string{"Image": "/usr/bin/id", "User": user, "ProcessId": fmt.Sprint(pid), "CommandLine": fmt.Sprint("id ", pid)}}
	if !c.r.Match(ev) {
		panic("no match")
	}
	return c.Add("r", endpoint, ev, time.Unix(1_800_000_000, 0).Add(at), 1)
}

func TestCounterCountsByEventTime(t *testing.T) {
	c := newCounting(t, countRule) // 4 in 5m
	for i := range 3 {
		if h := c.run("a", "root", i, time.Duration(i)*time.Minute); h != nil {
			t.Fatalf("early: %+v", h)
		}
	}
	// Other users and endpoints are other counts, and what is delivered
	// again is not another event.
	for i := range 3 {
		if c.run("a", "alice", i, 0) != nil || c.run("b", "root", i, 0) != nil || c.run("a", "root", i, time.Duration(i)*time.Minute) != nil {
			t.Fatal("counts are mixed up")
		}
	}
	if h := c.run("a", "root", 9, 5*time.Minute+time.Second); h != nil {
		t.Fatalf("outside the window of the first: %+v", h)
	}
	// It comes last but belongs in between.
	h := c.run("a", "ROOT", 4, 3*time.Minute)
	if h == nil || h.Count != 4 || h.Last.Sub(h.First) != 3*time.Minute {
		t.Fatalf("a late event: %+v", h)
	}
	// The events of a hit are used up, whether new or delivered again.
	for i := range 3 {
		if h := c.run("a", "root", i, time.Duration(i)*time.Minute); h != nil {
			t.Fatalf("counted twice: %+v", h)
		}
	}
	for i := range 2 {
		if h := c.run("a", "root", 20+i, 5*time.Minute+time.Duration(i+2)*time.Second); h != nil {
			t.Fatalf("too few new ones: %+v", h)
		}
	}
	if h := c.run("a", "root", 30, 6*time.Minute); h == nil {
		t.Error("four new ones were not a second hit")
	}
	// One event can stand for several alike.
	ev := Event{Kind: "process", Fields: map[string]string{"Image": "/usr/bin/id", "User": "bob"}}
	if h := c.Add("r", "a", ev, c.clock, 7); h == nil || h.Count != 7 {
		t.Errorf("coalesced: %+v", h)
	}
}

func TestCounterUndo(t *testing.T) {
	c := newCounting(t, countRule)
	for i := range 3 {
		c.run("a", "root", i, 0)
	}
	h := c.run("a", "root", 3, time.Second)
	if h == nil {
		t.Fatal("no hit")
	}
	if c.run("a", "root", 3, time.Second) != nil {
		t.Error("the same event completed the count twice")
	}
	c.Undo(h)
	if h := c.run("a", "root", 3, time.Second); h == nil || h.Count != 4 {
		t.Errorf("delivered again after the hit was not recorded: %+v", h)
	}
}

func TestCounterDifferentValues(t *testing.T) {
	c := newCounting(t, strings.Replace(countRule, "count() by User > 3", "count(CommandLine) by User >= 3", 1))
	for i := range 50 {
		if h := c.run("a", "root", i%2, time.Duration(i)*time.Second); h != nil {
			t.Fatalf("two values are not three: %+v", h)
		}
	}
	if c.total != 2 {
		t.Errorf("%d entries for two values", c.total)
	}
	if h := c.run("a", "root", 2, 5*time.Minute+48*time.Second); h == nil || h.Count != 3 {
		t.Errorf("three within the window of their last events: %+v", h)
	}
	if h := c.run("a", "root", 3, 6*time.Minute); h != nil {
		t.Errorf("one new value after a hit: %+v", h)
	}
	// Without the field there is nothing to count.
	if c.Add("r", "a", Event{Kind: "process", Fields: map[string]string{"User": "root"}}, c.clock, 1) != nil || c.total != 4 {
		t.Errorf("an event without the field was counted: %d", c.total)
	}
}

func TestCounterRestart(t *testing.T) {
	c := newCounting(t, countRule)
	for i := range 3 {
		c.run("a", "root", i, 0)
	}
	saved, err := c.Save()
	if err != nil || len(saved) != 1 {
		t.Fatalf("%v %v", saved, err)
	}
	if again, _ := c.Save(); len(again) != 0 {
		t.Error("an unchanged rule was saved again")
	}
	next := newCounting(t, countRule)
	if err := next.Restore("r", saved["r"]); err != nil || next.total != 3 {
		t.Fatalf("%d entries, %v", next.total, err)
	}
	if next.run("a", "root", 2, 0) != nil {
		t.Error("an event delivered again after the restart was counted again")
	}
	if next.run("a", "root", 3, 0) == nil {
		t.Error("the count did not continue")
	}
	edited := newCounting(t, strings.Replace(countRule, "> 3", "> 4", 1))
	if err := edited.Restore("r", saved["r"]); err != nil || edited.total != 0 {
		t.Errorf("a changed rule took over the old count: %d %v", edited.total, err)
	}
	if err := next.Restore("r", []byte("junk")); err == nil {
		t.Error("junk was accepted")
	}
	// Saving a rule with the same source keeps its count, another one resets it.
	next.SetRules(map[string]*Rule{"r": one(t, countRule)})
	if next.total == 0 {
		t.Error("loading the rules again lost the count")
	}
	next.SetRules(map[string]*Rule{"r": edited.r})
	if next.total != 0 || len(next.rules["r"].groups) != 0 {
		t.Error("a changed rule kept the count")
	}
}

func (c *Counter) check(t *testing.T) {
	t.Helper()
	total := 0
	for _, top := range c.rules {
		top.each(func(r *counted) {
			n := 0
			for _, g := range r.groups {
				n += len(g.E)
				if !slices.IsSortedFunc(g.E, func(a, b entry) int { return int(a.At - b.At) }) {
					t.Fatal("entries out of order")
				}
			}
			if n != r.n {
				t.Fatalf("%d entries, counted as %d", n, r.n)
			}
			total += n
		})
	}
	if total != c.total {
		t.Fatalf("%d entries in all, counted as %d", total, c.total)
	}
}

func TestCounterIsBounded(t *testing.T) {
	c := newCounting(t, countRule)
	c.maxPerRule, c.maxTotal, c.maxGroup = 100, 150, 20
	c.SetRules(map[string]*Rule{"r": c.r, "s": c.r})
	rnd := rand.New(rand.NewSource(1))
	for i := range 5000 {
		c.clock = c.clock.Add(time.Second)
		user, at := fmt.Sprint("u", rnd.Intn(400)), time.Duration(i-rnd.Intn(300))*time.Second
		if i%3 == 0 {
			user = "busy"
		}
		ev := Event{Kind: "process", Fields: map[string]string{"User": user, "ProcessId": fmt.Sprint(i)}}
		c.Add([]string{"r", "s"}[i%2], "a", ev, time.Unix(1_800_000_000, 0).Add(at), 1)
		if c.total > 170 || c.rules["r"].n > 120 {
			t.Fatalf("after %d events: %d entries, %d of one rule", i, c.total, c.rules["r"].n)
		}
	}
	c.check(t)
	if c.Forgotten() == 0 || c.Forgotten() != 0 {
		t.Error("what was forgotten is not reported once")
	}
	// Groups that stay quiet go away on their own.
	c.clock = c.clock.Add(48 * time.Hour)
	c.run("a", "new", 1, 60*time.Hour)
	if n := len(c.rules["r"].groups); n != 1 {
		t.Errorf("%d groups after two quiet days", n)
	}
	c.check(t)
}

// A clock that ran ahead and was corrected must not silence the endpoint.
func TestCounterClockSetBack(t *testing.T) {
	c := newCounting(t, countRule)
	c.run("a", "root", 1, 30*24*time.Hour)
	c.run("a", "root", 2, 30*24*time.Hour+time.Hour)
	var h *Hit
	for i := range 4 {
		h = c.run("a", "root", 10+i, time.Duration(i)*time.Second)
	}
	if h == nil {
		t.Error("events after the correction are ignored")
	}
	c.check(t)
}

// Whatever the order and however often events are delivered, a count that is
// never reached within the window is never reported, and one that is reached
// once is reported once.
func TestCounterAnyOrder(t *testing.T) {
	for seed := range int64(200) {
		rnd := rand.New(rand.NewSource(seed))
		c := newCounting(t, countRule)
		type ev struct {
			pid int
			at  time.Duration
		}
		// Four together, others too far apart.
		evs := []ev{{1, 0}, {2, time.Minute}, {3, 2 * time.Minute}, {4, 5 * time.Minute}, {5, 11 * time.Minute}}
		evs = append(evs, evs...)
		rnd.Shuffle(len(evs), func(i, j int) { evs[i], evs[j] = evs[j], evs[i] })
		hits := 0
		for _, e := range evs {
			if c.run("a", "root", e.pid, e.at) != nil {
				hits++
			}
		}
		// The last one is more than two windows after the first, so in some
		// orders the first ones are too late to count.
		if hits > 1 || (hits == 0 && slices.Index(evs, ev{5, 11 * time.Minute}) > slices.Index(evs, ev{1, 0})) {
			first5 := slices.Index(evs, ev{5, 11 * time.Minute})
			seen := map[int]bool{}
			for _, e := range evs[:first5] {
				seen[e.pid] = true
			}
			if hits > 1 || len(seen) == 4 {
				t.Fatalf("seed %d: %d hits for %v", seed, hits, evs)
			}
		}
	}
}
