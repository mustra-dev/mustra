package sigma

import (
	"fmt"
	"math/rand"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// The example of the correlation specification: many failures and then a
// success, here with commands, whose events mustra has.
const nestedRules = `title: Failed
name: failed
logsource: {category: process_creation}
detection: {s: {CommandLine|contains: fail}, condition: s}
---
title: Many failures
name: many
correlation:
  type: event_count
  rules: [failed]
  group-by: [User]
  timespan: 5m
  condition: {gte: 3}
---
title: Success
name: success
logsource: {category: process_creation}
detection: {s: {CommandLine|contains: good}, condition: s}
---
title: Many failures and then a success
correlation:
  type: temporal_ordered
  rules: [many, success]
  group-by: [User]
  timespan: 10m
level: high
`

// onlyMany has another correlation in place of the sequence.
func onlyMany(t *testing.T, correlation string) string {
	return swapped(t, nestedRules, `---
title: Success
name: success
logsource: {category: process_creation}
detection: {s: {CommandLine|contains: good}, condition: s}
`, "", "type: temporal_ordered\n  rules: [many, success]\n  group-by: [User]\n  timespan: 10m", correlation)
}

func did(what, user string, n int) Event {
	return Event{Kind: "process", Fields: map[string]string{"Image": "/bin/x", "CommandLine": fmt.Sprint(what, " ", n), "User": user}}
}

func swapped(t *testing.T, src string, pairs ...string) string {
	t.Helper()
	for i := 0; i < len(pairs); i += 2 {
		if !strings.Contains(src, pairs[i]) {
			t.Fatalf("no %q", pairs[i])
		}
		src = strings.Replace(src, pairs[i], pairs[i+1], 1)
	}
	return src
}

func TestNestedParsing(t *testing.T) {
	r := one(t, nestedRules)
	if got := r.Count.String(); got != "all of its rules in order (Many failures, then Success) within 10m on one endpoint with the same User" {
		t.Error(got)
	}
	var parts []string
	for _, p := range r.Parts() {
		parts = append(parts, p.Title)
	}
	if !slices.Equal(parts, []string{"Failed", "Success"}) || !slices.Equal(r.Kinds(), []string{"process"}) ||
		r.Logsource.Category != "process_creation" || !slices.Equal(r.Fields, []string{"CommandLine", "User"}) {
		t.Errorf("parts %v, kinds %v, %q, fields %v", parts, r.Kinds(), r.Logsource.Category, r.Fields)
	}
	if again := one(t, r.Source); again.Source != r.Source || strings.Count(r.Source, "\n---\n") != 3 {
		t.Errorf("source:\n%s", r.Source)
	}
	// In any order, and with a rule that two of them name: it is in the
	// source once, or that would not compile again.
	docs := strings.Split(swapped(t, nestedRules, "rules: [many, success]", "rules: [many, success, failed]"), "---\n")
	slices.Reverse(docs)
	r = one(t, strings.Join(docs, "\n---\n"))
	if again := one(t, r.Source); again.Source != r.Source || strings.Count(r.Source, "\n---\n") != 3 || len(r.Parts()) != 2 {
		t.Errorf("source:\n%s", r.Source)
	}
	// The older form of a count, and names for what it counts by.
	r = one(t, `title: a
name: a
logsource: {category: process_creation}
detection: {s: {Image|endswith: /curl}, timeframe: 1m, condition: s | count() by User > 2}
---
title: b
name: b
logsource: {category: network_connection}
detection: {s: {DestinationPort: 4444}, condition: s}
---
title: c
correlation:
  type: event_count
  rules: [a, b]
  aliases: {who: {a: User, b: Image}}
  group-by: [who]
  timespan: 1h
  condition: {gte: 2}
`)
	if got := r.Count.String(); got != "at least 2 matches of a or b within 1h on one endpoint with the same who" {
		t.Error(got)
	}
	if !slices.Equal(r.Fields, []string{"DestinationPort", "Image", "User"}) || r.Logsource.Category != "process_creation, network_connection" {
		t.Errorf("fields %v, %q", r.Fields, r.Logsource.Category)
	}
	// A correlation that has the name of its own rule meant the rule before
	// correlations could be named, and still does.
	one(t, swapped(t, correlationRules, "title: Many destinations", "title: Many destinations\nname: outbound", "    - 5638f7c0-ac70-491d-8465-2a65075e0d86", "    - outbound"))
}

func TestNestedRefusals(t *testing.T) {
	for _, c := range []struct{ src, msg string }{
		{swapped(t, nestedRules, "rules: [failed]", "rules: [last]", "title: Many failures and then a success\n", "title: Many failures and then a success\nname: last\n"), "waits for this one in turn"},
		{swapped(t, nestedRules, "name: many\n", "name: many\nid: me\n", "rules: [failed]", "rules: [me]"), "waits for this one in turn"},
		{swapped(t, nestedRules, "name: many\n", "name: many\nmustra_fleet: true\n"), "add mustra_fleet: true"},
		{swapped(t, nestedRules, "  group-by: [User]\n  timespan: 10m", "  group-by: [Image]\n  timespan: 10m"), "field \"Image\" is not one that rule \"Many failures\" counts by; available: User"},
		{swapped(t, nestedRules, "  group-by: [User]\n  timespan: 5m", "  timespan: 5m"), "does not count by any field"},
		{swapped(t, nestedRules, "  timespan: 5m\n", ""), "no usable rule here has the name or id \"many\""},
	} {
		rules, errs := Parse(c.src)
		found := slices.ContainsFunc(errs, func(e *Error) bool { return strings.Contains(e.Msg, c.msg) })
		if !found || slices.ContainsFunc(rules, func(r *Rule) bool { return r.Title == "Many failures and then a success" }) {
			t.Errorf("want …%s…, got %v", c.msg, errs)
		}
	}
}

// Each level names the one below many times: small to write, and what it takes
// to evaluate would grow with every level.
func TestNestedIsBounded(t *testing.T) {
	leaf := "title: l\nname: r0\nlogsource: {category: process_creation}\ndetection: {s: {User: x}, condition: s}\n"
	chain := func(levels, wide int) string {
		src := leaf
		for i := 1; i <= levels; i++ {
			names := []string{}
			for w := range wide {
				src += fmt.Sprintf("---\ntitle: c%d-%d\nname: r%d%s\ncorrelation: {type: event_count, rules: [%s], timespan: 1m, condition: {gte: 1}}\n",
					i, w, i, strings.Repeat("x", w), func() string {
						if i == 1 {
							return "r0"
						}
						for x := range wide {
							names = append(names, fmt.Sprintf("r%d%s", i-1, strings.Repeat("x", x)))
						}
						defer func() { names = nil }()
						return strings.Join(names, ", ")
					}())
			}
		}
		return src
	}
	if _, errs := Parse(chain(maxNested, 1)); len(errs) != 0 {
		t.Errorf("%d levels: %v", maxNested, errs[0])
	}
	start := time.Now()
	for _, src := range []string{chain(maxNested+1, 1), chain(2000, 1), chain(60, 8)} {
		if _, errs := Parse(src); len(errs) == 0 || !strings.Contains(errs[0].Msg, "at most 40") {
			t.Errorf("accepted, or %v", errs)
		}
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestNestedSequence(t *testing.T) {
	c := newCounting(t, nestedRules)
	if c.see(t, did("good", "root", 0), 0) != nil {
		t.Fatal("a success alone")
	}
	for i := range 3 {
		if c.see(t, did("fail", "root", i), time.Duration(i+1)*time.Minute) != nil || c.see(t, did("fail", "eve", i), time.Duration(i+1)*time.Hour) != nil {
			t.Fatal("failures alone")
		}
	}
	if c.see(t, did("good", "eve", 0), 3*time.Hour+time.Minute) != nil || c.see(t, did("good", "bob", 0), 4*time.Minute) != nil {
		t.Fatal("another user, or failures that are too far apart")
	}
	h := c.see(t, did("good", "root", 1), 5*time.Minute)
	if h == nil || h.Count != 2 || !slices.Equal(h.By, []string{"root"}) || h.Rules[0].Rule != "Many failures" ||
		h.Rules[0].At.Sub(time.Unix(1_800_000_000, 0)) != 3*time.Minute || h.Last.Sub(h.First) != 2*time.Minute {
		t.Fatalf("%+v", h)
	}
	if c.see(t, did("good", "root", 2), 6*time.Minute) != nil {
		t.Error("the failures were used again")
	}
	// The success was the event that arrived first.
	c = newCounting(t, nestedRules)
	c.see(t, did("good", "root", 0), 9*time.Minute)
	for i := range 2 {
		c.see(t, did("fail", "root", i), time.Duration(i)*time.Minute)
	}
	if c.see(t, did("fail", "root", 2), 2*time.Minute) == nil {
		t.Error("late failures")
	}
	c.check(t)
}

// What could not be recorded is delivered again, and then has to be a hit
// again, also when the event completed the inner count on the way.
func TestNestedUndo(t *testing.T) {
	c := newCounting(t, strings.Replace(nestedRules, "temporal_ordered", "temporal", 1))
	c.see(t, did("good", "root", 0), 0)
	c.see(t, did("fail", "root", 0), time.Minute)
	c.see(t, did("fail", "root", 1), 2*time.Minute)
	last := func() *Hit { return c.see(t, did("fail", "root", 2), 3*time.Minute) }
	h := last()
	if h == nil || len(h.inner) != 1 {
		t.Fatalf("%+v", h)
	}
	if last() != nil {
		t.Fatal("delivered twice and a hit twice")
	}
	c.Undo(h)
	if last() == nil {
		t.Error("not a hit again after it was taken back")
	}
	if last() != nil {
		t.Error("a hit twice")
	}
}

func TestNestedRestart(t *testing.T) {
	c := newCounting(t, nestedRules)
	c.see(t, did("fail", "root", 0), 0)
	c.see(t, did("fail", "root", 1), time.Second)
	for step := range 2 {
		saved, err := c.Save()
		if err != nil || saved["r"] == nil {
			t.Fatal(err)
		}
		was := c.total
		c = newCounting(t, nestedRules)
		if err := c.Restore("r", saved["r"]); err != nil || c.total != was || was == 0 {
			t.Fatalf("%d entries of %d, %v", c.total, was, err)
		}
		if step == 0 && c.see(t, did("fail", "root", 2), 2*time.Second) != nil {
			t.Fatal("a hit without the success")
		}
	}
	if c.see(t, did("good", "root", 0), 3*time.Second) == nil {
		t.Error("the sequence did not continue")
	}
	c.check(t)
}

// Different users that each had many failures: a count of values, and the same
// over all endpoints.
func TestNestedValues(t *testing.T) {
	src := onlyMany(t, "type: value_count\n  rules: [many]\n  timespan: 10m\n  condition: {field: User, gte: 2}")
	fail := func(c *counting, endpoint, user string, from int) (h *Hit) {
		for i := range 3 {
			h = c.Add("r", endpoint, did("fail", user, from+i), time.Unix(1_800_000_000+int64(from+i), 0), 1)
		}
		return h
	}
	c := newCounting(t, src)
	if fail(c, "a", "root", 0) != nil || fail(c, "a", "root", 10) != nil || fail(c, "b", "eve", 20) != nil {
		t.Fatal("one user, or two on different endpoints")
	}
	if h := fail(c, "a", "eve", 30); h == nil || h.Count != 2 {
		t.Fatalf("%+v", h)
	}
	c = newCounting(t, swapped(t, src, "title: Many failures and then a success\n", "title: Many failures and then a success\nmustra_fleet: true\n"))
	if fail(c, "a", "root", 0) != nil {
		t.Fatal("one user")
	}
	if h := fail(c, "b", "eve", 20); h == nil || !slices.Equal(h.Endpoints, []string{"a", "b"}) {
		t.Fatalf("over all endpoints: %+v", h)
	}
	// How many endpoints had many failures.
	c = newCounting(t, swapped(t, src, "field: User", "field: Computer"))
	if fail(c, "a", "root", 0) != nil || fail(c, "a", "eve", 10) != nil {
		t.Fatal("one endpoint")
	}
	if h := fail(c, "b", "root", 20); h == nil || len(h.Endpoints) != 2 {
		t.Fatalf("endpoints: %+v", h)
	}
	c.check(t)
}

// A count of counts, against dividing: 3 failures are one match, and 4 of
// those a hit, whatever else is delivered twice in between.
func TestNestedCountOfCounts(t *testing.T) {
	src := swapped(t, onlyMany(t, "type: event_count\n  rules: [many]\n  group-by: [User]\n  timespan: 1d\n  condition: {gte: 4}"), "timespan: 5m", "timespan: 1d")
	for seed := range int64(50) {
		rnd := rand.New(rand.NewSource(seed))
		c := newCounting(t, src)
		n := map[string]int{}
		for range 200 {
			user := []string{"root", "eve"}[rnd.Intn(2)]
			n[user]++
			at := time.Duration(n[user]) * time.Second
			got := c.see(t, did("fail", user, n[user]), at) != nil
			if want := n[user]%12 == 0; got != want {
				t.Fatalf("seed %d: failure %d of %s: %v", seed, n[user], user, got)
			}
			if rnd.Intn(3) == 0 && c.see(t, did("fail", user, n[user]), at) != nil {
				t.Fatal("delivered twice and a hit twice")
			}
		}
		c.check(t)
	}
}

func TestNestedFlood(t *testing.T) {
	c := newCounting(t, nestedRules)
	c.maxPerRule, c.maxTotal = 100, 150
	for i := range 5000 {
		c.see(t, did("fail", fmt.Sprint("u", i%700), i), time.Duration(i)*time.Second)
		if c.total > 150 {
			t.Fatalf("%d entries", c.total)
		}
	}
	if c.Forgotten() == 0 {
		t.Error("nothing was forgotten")
	}
	c.check(t)
}

// The rules in the guide are there to be copied.
func TestGuideRules(t *testing.T) {
	guide, err := os.ReadFile("../../docs/guides/hunt.md")
	if err != nil {
		t.Fatal(err)
	}
	n, nested := 0, false
	for _, m := range regexp.MustCompile("(?s)```yaml\r?\n(.*?)```").FindAllStringSubmatch(string(guide), -1) {
		if !strings.Contains(m[1], "title:") {
			continue
		}
		n++
		rules, errs := Parse(m[1])
		if len(errs) > 0 {
			t.Errorf("%v\n%s", errs[0], m[1])
			continue
		}
		c := NewCounter()
		c.SetRules(map[string]*Rule{"r": rules[len(rules)-1]})
		if r := c.rules["r"]; r == nil || r.inner == nil {
			continue
		}
		nested = true
		see := func(message string, at int) *Hit {
			ev := rules[0].Parts()[0].Sample(map[string]string{"message": message, "src_ip": "192.0.2.1"})
			if !rules[0].Match(ev) {
				t.Fatalf("%q does not match", message)
			}
			return c.Add("r", "a", ev, time.Unix(int64(at), 0), 1)
		}
		for i := range 5 {
			if see(fmt.Sprint("Failed password for root from 192.0.2.1 port ", i), i) != nil {
				t.Error("failures alone")
			}
		}
		if see("Accepted password for root from 192.0.2.1 port 9", 6) == nil {
			t.Error("the example of the guide does not fire")
		}
	}
	if n < 5 || !nested {
		t.Errorf("only %d rules found in the guide", n)
	}
}
