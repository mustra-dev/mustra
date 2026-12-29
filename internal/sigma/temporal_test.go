package sigma

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

const temporalRules = `title: Shell started
name: shell
logsource: {category: process_creation}
detection: {s: {Image|endswith: /sh}, condition: s}
---
title: Download
name: download
logsource: {category: process_creation}
detection: {s: {CommandLine|contains: curl}, condition: s}
---
title: Connection to an odd port
name: odd
logsource: {category: network_connection}
detection: {s: {DestinationPort: 4444}, condition: s}
---
title: Shell, download, connection
correlation:
  type: temporal_ordered
  rules: [shell, download, odd]
  group-by: [User]
  timespan: 5m
level: high
`

func unordered(src string) string {
	return strings.Replace(src, "temporal_ordered", "temporal", 1)
}

var (
	shellEv    = Event{Kind: "process", Fields: map[string]string{"Image": "/bin/sh", "CommandLine": "sh", "User": "root"}}
	downloadEv = Event{Kind: "process", Fields: map[string]string{"Image": "/usr/bin/curl", "CommandLine": "curl x", "User": "root"}}
	bothEv     = Event{Kind: "process", Fields: map[string]string{"Image": "/bin/sh", "CommandLine": "sh -c curl", "User": "root"}}
	oddEv      = Event{Kind: "network", Fields: map[string]string{"DestinationPort": "4444", "User": "root"}}
)

func (c *counting) see(t *testing.T, ev Event, at time.Duration) *Hit {
	t.Helper()
	if !c.r.Match(ev) {
		t.Fatalf("no rule matches %v", ev)
	}
	return c.Add("r", "a", ev, time.Unix(1_800_000_000, 0).Add(at), 1)
}

func TestTemporalParsing(t *testing.T) {
	r := one(t, temporalRules)
	if c := r.Count; !c.Ordered || c.Min != 3 || len(c.Rules) != 3 || c.Window != 5*time.Minute || len(r.Parts()) != 3 {
		t.Fatalf("%+v", r.Count)
	}
	if got := r.Count.String(); got != "all of its rules in order (Shell started, then Download, then Connection to an odd port) within 5m on one endpoint with the same User" {
		t.Error(got)
	}
	if again := one(t, r.Source); again.Source != r.Source || !slices.Equal(again.Count.Rules, r.Count.Rules) {
		t.Errorf("source:\n%s", r.Source)
	}
	r = one(t, strings.Replace(unordered(temporalRules), "timespan: 5m", "timespan: 5m\n  condition: {gte: 2}", 1))
	if got := r.Count.String(); r.Count.Ordered || r.Count.Min != 2 || !strings.HasPrefix(got, "at least 2 of its 3 rules (Shell started, Download, ") {
		t.Errorf("%s %+v", got, r.Count)
	}
	// gt 2 of 3 is all of them, which an ordered one may say.
	one(t, strings.Replace(temporalRules, "timespan: 5m", "timespan: 5m\n  condition: {gt: 2}", 1))
}

func TestTemporalRefusals(t *testing.T) {
	sub := func(old, new string) string {
		if !strings.Contains(temporalRules, old) {
			t.Fatalf("no %q", old)
		}
		return strings.Replace(temporalRules, old, new, 1)
	}
	alias := func(a string) string { return sub("group-by: [User]", "group-by: [who]\n  aliases: "+a) }
	for _, c := range []struct{ src, msg string }{
		{sub("[shell, download, odd]", "[shell]"), "at least two rules"},
		{sub("[shell, download, odd]", "[shell, odd, shell]"), "named twice"},
		{sub("timespan: 5m", "timespan: 5m\n  condition: {gte: 2}"), "waits for all of its 3 rules"},
		{unordered(sub("timespan: 5m", "timespan: 5m\n  condition: {gte: 4}")), "only 3 rules"},
		{unordered(sub("timespan: 5m", "timespan: 5m\n  condition: shell and odd")), "expression over the rules"},
		{sub("timespan: 5m", "timespan: 5m\n  condition: {lt: 2}"), "only \"more than\""},
		{sub("group-by: [User]", "group-by: [Image, CommandLine]"), "field \"CommandLine\" is not in mustra's network events"},
		{alias("{who: {shell: User, download: User}}"), "no field for rule \"Connection to an odd port\""},
		{alias("{who: {shell: User, download: User, odd: CommandLine}}"), "field \"CommandLine\""},
		{alias("{who: {shell: User, download: User, other: User}}"), "not one of the rules"},
		{alias("{who: {shell: User, download: User, odd: Computer}}"), "means the endpoint for some"},
		{alias("{who: User}"), "names, for each rule"},
	} {
		if _, errs := Parse(c.src); len(errs) == 0 || !strings.Contains(errs[len(errs)-1].Msg, c.msg) {
			t.Errorf("want …%s…, got %v", c.msg, errs)
		}
	}
}

func TestTemporalOrdered(t *testing.T) {
	c := newCounting(t, temporalRules)
	if c.see(t, oddEv, 0) != nil || c.see(t, downloadEv, time.Minute) != nil || c.see(t, shellEv, 2*time.Minute) != nil {
		t.Fatal("the wrong order was a hit")
	}
	if c.see(t, downloadEv, 3*time.Minute) != nil {
		t.Fatal("two of three were a hit")
	}
	h := c.see(t, oddEv, 4*time.Minute)
	if h == nil || h.Count != 3 || h.Last.Sub(h.First) != 2*time.Minute || !slices.Equal(h.By, []string{"root"}) || len(h.Rules) != 3 ||
		h.Rules[0].Rule != "Shell started" || h.Rules[1].At.Sub(h.First) != time.Minute || h.Rules[2].At != h.Last {
		t.Fatalf("%+v", h)
	}
	if c.see(t, oddEv, 4*time.Minute+time.Second) != nil || c.see(t, oddEv, 4*time.Minute) != nil {
		t.Error("the events of a hit were used again")
	}
	c.Undo(h)
	if c.see(t, oddEv, 4*time.Minute) == nil {
		t.Error("not a hit again after it was taken back")
	}
	// Too far apart.
	c = newCounting(t, temporalRules)
	if c.see(t, shellEv, 0) != nil || c.see(t, downloadEv, 3*time.Minute) != nil || c.see(t, oddEv, 5*time.Minute+time.Second) != nil {
		t.Error("a hit outside the window")
	}
	// The first of them arrives last.
	if c.see(t, shellEv, 2*time.Minute) == nil {
		t.Error("a late event did not complete the sequence")
	}
	// One event is not two steps, but another one makes it so.
	c = newCounting(t, temporalRules)
	if c.see(t, bothEv, 0) != nil || c.see(t, oddEv, time.Second) != nil {
		t.Error("one event was two steps")
	}
	if c.see(t, bothEv, 2*time.Second) != nil || c.see(t, oddEv, 3*time.Second) == nil {
		t.Error("two events that each match two rules are two steps")
	}
	// Events of one time are in any order.
	c = newCounting(t, temporalRules)
	if c.see(t, oddEv, 0) != nil || c.see(t, downloadEv, 0) != nil || c.see(t, shellEv, 0) == nil {
		t.Error("events of the same time")
	}
}

func TestTemporalUnordered(t *testing.T) {
	c := newCounting(t, unordered(temporalRules))
	for i := range 20 {
		if c.see(t, downloadEv, time.Duration(i)*time.Second) != nil {
			t.Fatal("one rule often is not three")
		}
	}
	if c.see(t, oddEv, time.Minute) != nil {
		t.Fatal("two of three were a hit")
	}
	h := c.see(t, shellEv, 2*time.Minute)
	if h == nil || h.Count != 3 || h.Rules[0].Rule != "Download" || h.Rules[2].Rule != "Shell started" {
		t.Fatalf("%+v", h)
	}
	if c.see(t, shellEv, 3*time.Minute) != nil {
		t.Error("the events of a hit were used again")
	}
	// Another user, and an event that does not say whose it is.
	c = newCounting(t, unordered(temporalRules))
	other := Event{Kind: "network", Fields: map[string]string{"DestinationPort": "4444", "User": "alice"}}
	none := Event{Kind: "network", Fields: map[string]string{"DestinationPort": "4444"}}
	c.see(t, shellEv, 0)
	c.see(t, downloadEv, 0)
	if c.see(t, other, 0) != nil || c.see(t, none, 0) != nil || c.see(t, oddEv, 0) == nil {
		t.Error("events of different users were related")
	}
	if n := len(c.rules["r"].groups); n != 2 {
		t.Errorf("%d groups", n)
	}
}

// An alias names a field that is called differently in each rule's events.
func TestTemporalAliases(t *testing.T) {
	src := `title: Started
name: started
logsource: {category: process_creation}
detection: {s: {Image|endswith: /dropper}, condition: s}
---
title: Starts something
name: child
logsource: {category: process_creation}
detection: {s: {ParentImage|contains: /tmp/}, condition: s}
---
title: Dropper and child
correlation:
  type: temporal_ordered
  rules: [started, child]
  group-by: [program, host]
  aliases:
    program: {started: Image, child: ParentImage}
    host: {started: ComputerName, child: Computer}
  timespan: 1m
`
	c := newCounting(t, src)
	if got := c.r.Count.By; !slices.Equal(got, []string{"program"}) || !slices.Contains(c.r.Fields, "ParentImage") || slices.Contains(c.r.Fields, "program") {
		t.Fatalf("by %v, fields %v", got, c.r.Fields)
	}
	start := func(image, parent string) Event {
		return Event{Kind: "process", Fields: map[string]string{"Image": image, "ParentImage": parent}}
	}
	if c.see(t, start("/tmp/dropper", "/bin/sh"), 0) != nil || c.see(t, start("/bin/id", "/tmp/other"), time.Second) != nil {
		t.Error("the child of another program was related")
	}
	if h := c.see(t, start("/bin/id", "/tmp/Dropper"), 2*time.Second); h == nil || !slices.Equal(h.By, []string{"/tmp/Dropper"}) {
		t.Errorf("%+v", h)
	}
	// One event that ends one sequence and starts another.
	if c.see(t, start("/tmp/a/dropper", "/bin/sh"), 10*time.Second) != nil || c.see(t, start("/tmp/b/dropper", "/tmp/a/dropper"), 11*time.Second) == nil ||
		c.see(t, start("/bin/id", "/tmp/b/dropper"), 12*time.Second) == nil {
		t.Error("a chain of two sequences")
	}
}

func TestTemporalRestart(t *testing.T) {
	c := newCounting(t, temporalRules)
	c.see(t, shellEv, 0)
	c.see(t, downloadEv, time.Second)
	saved, err := c.Save()
	if err != nil {
		t.Fatal(err)
	}
	next := newCounting(t, temporalRules)
	if err := next.Restore("r", saved["r"]); err != nil || next.total != 2 {
		t.Fatalf("%d entries, %v", next.total, err)
	}
	if next.see(t, oddEv, 2*time.Second) == nil {
		t.Error("the sequence did not continue")
	}
	// A part that cannot be is not used as an index.
	for _, g := range c.rules["r"].groups {
		g.E[0].Part = 200
	}
	c.rules["r"].dirty = true
	saved, _ = c.Save()
	next = newCounting(t, temporalRules)
	if err := next.Restore("r", saved["r"]); err != nil || next.total != 0 {
		t.Errorf("%d entries, %v", next.total, err)
	}
}

// Many events of one rule do not push out the one of another.
func TestTemporalFlood(t *testing.T) {
	for _, src := range []string{temporalRules, unordered(temporalRules)} {
		c := newCounting(t, strings.Replace(src, "5m", "1d", 1))
		c.maxGroup = 50
		c.see(t, shellEv, 0)
		for i := range 5000 {
			c.see(t, downloadEv, time.Duration(i+1)*time.Second)
			if c.total > 51 {
				t.Fatalf("%d entries", c.total)
			}
		}
		if h := c.see(t, oddEv, 2*time.Hour); h == nil || h.Last.Sub(h.First) != 2*time.Hour {
			t.Errorf("%+v", h)
		}
		c.check(t)
	}
}

// Compared with trying every combination: the first hit is reported exactly
// when one exists, in whatever order the events arrive.
func TestTemporalAgainstEveryCombination(t *testing.T) {
	const window = 5 * time.Minute
	evs := []Event{shellEv, downloadEv, oddEv, bothEv}
	matches := [][]int{{0}, {1}, {2}, {0, 1}}
	type seen struct{ ev, at int }
	for seed := range int64(4000) {
		rnd := rand.New(rand.NewSource(seed))
		ordered := seed%2 == 0
		src := temporalRules
		if !ordered {
			src = unordered(src)
		}
		c := newCounting(t, src)
		var past []seen
		for range 8 {
			// Times are close enough that nothing is too old to count.
			e := seen{rnd.Intn(len(evs)), rnd.Intn(10)}
			if rnd.Intn(5) > 0 && e.ev == 2 {
				e.ev = rnd.Intn(2)
			}
			past = append(past, e)
			want := false
			for _, x := range past {
				for _, y := range past {
					for _, z := range past {
						if !slices.Contains(matches[x.ev], 0) || !slices.Contains(matches[y.ev], 1) || !slices.Contains(matches[z.ev], 2) {
							continue
						}
						span := time.Duration(max(x.at, y.at, z.at)-min(x.at, y.at, z.at)) * time.Minute
						if span > window || ordered && (x == y || x.at > y.at || y.at > z.at) {
							continue
						}
						want = true
					}
				}
			}
			got := c.see(t, evs[e.ev], time.Duration(e.at)*time.Minute) != nil
			if got != want {
				t.Fatalf("seed %d, ordered %v: got %v, want %v after %s", seed, ordered, got, want, fmt.Sprint(past))
			}
			if got {
				break
			}
		}
		c.check(t)
	}
}
