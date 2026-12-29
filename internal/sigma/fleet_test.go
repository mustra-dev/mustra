package sigma

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestFleetCounts(t *testing.T) {
	base := time.Unix(1_800_000_000, 0)
	start := func(src string) (*Counter, *Rule) {
		r := one(t, src)
		c := NewCounter()
		c.now = func() time.Time { return base }
		c.SetRules(map[string]*Rule{"r": r})
		return c, r
	}
	count := func(what string) string {
		return "title: t\nmustra_fleet: true\nlogsource: {service: sshd}\ndetection:\n  s: {message|startswith: Failed}\n  timeframe: 5m\n  condition: s | " + what + "\n"
	}
	failed := func(ip, user string) Event {
		return Event{Kind: KindLog, Op: Sshd, OS: "linux", Fields: map[string]string{"message": "Failed password", "src_ip": ip, "user": user}}
	}

	c, r := start(count("count() by src_ip >= 4"))
	if got := r.Count.String(); got != "at least 4 events within 5m over all endpoints with the same src_ip" {
		t.Error(got)
	}
	// The same event at the same moment on two endpoints is two, delivered
	// twice it is one, and another address is not counted along.
	var h *Hit
	for i, e := range []struct{ on, ip string }{{"a", "192.0.2.1"}, {"b", "192.0.2.1"}, {"b", "192.0.2.1"}, {"a", "192.0.2.9"}} {
		if h = c.Add("r", e.on, failed(e.ip, "root"), base, 1); h != nil {
			t.Fatalf("event %d: %+v", i, h)
		}
	}
	saved, err := c.Save()
	if err != nil {
		t.Fatal(err)
	}
	c, _ = start(count("count() by src_ip >= 4"))
	if err := c.Restore("r", saved["r"]); err != nil {
		t.Fatal(err)
	}
	if h = c.Add("r", "a", failed("192.0.2.1", "root"), base.Add(time.Second), 1); h != nil {
		t.Fatalf("%+v", h)
	}
	if h = c.Add("r", "c", failed("192.0.2.1", "root"), base.Add(2*time.Second), 1); h == nil || h.Count != 4 {
		t.Fatalf("%+v", h)
	}
	if slices.Sort(h.Endpoints); !slices.Equal(h.Endpoints, []string{"a", "b", "c"}) {
		t.Errorf("endpoints %v", h.Endpoints)
	}

	c, _ = start(count("count(user) by src_ip > 2"))
	for i, u := range []string{"ann", "bob", "ann", "cy"} {
		h = c.Add("r", string(rune('a'+i)), failed("192.0.2.1", u), base.Add(time.Duration(i)*time.Second), 1)
		if (h != nil) != (u == "cy") {
			t.Fatalf("%s: %+v", u, h)
		}
	}
	if h.Count != 3 || !slices.Equal(h.Endpoints, []string{"b", "c", "d"}) {
		t.Errorf("%+v", h)
	}

	c, _ = start(strings.Replace(temporalRules, "title: Shell, download", "mustra_fleet: true\ntitle: Shell, download", 1))
	for i, x := range []struct {
		on string
		ev Event
	}{{"a", shellEv}, {"b", downloadEv}, {"a", oddEv}} {
		h = c.Add("r", x.on, x.ev, base.Add(time.Duration(i)*time.Second), 1)
	}
	if h == nil || len(h.Rules) != 3 || !slices.Equal(h.Endpoints, []string{"a", "b"}) {
		t.Errorf("%+v", h)
	}
	c.Undo(h)
	if h = c.Add("r", "a", oddEv, base.Add(2*time.Second), 1); h == nil || len(h.Endpoints) != 2 {
		t.Errorf("after undo: %+v", h)
	}
}

func TestFleetRefusals(t *testing.T) {
	const plain = "title: t\nlogsource: {service: sshd}\ndetection:\n  s: {a: b}\n"
	for src, msg := range map[string]string{
		"mustra_fleet: true\n" + plain + "  condition: s\n":                                                "matches single events",
		"mustra_fleet: maybe\n" + plain + "  timeframe: 5m\n  condition: s | count() > 3\n":                "true or false",
		"mustra_fleet: [true]\n" + plain + "  timeframe: 5m\n  condition: s | count() > 3\n":               "true or false",
		"mustra_fleet: true\n" + plain + "  timeframe: 5m\n  condition: s | count() by ComputerName > 3\n": "not by ComputerName",
		strings.Replace(correlationRules, "correlation:", "mustra_fleet: true\ncorrelation:", 1):           "not by ComputerName",
	} {
		if _, errs := Parse(src); len(errs) != 1 || !strings.Contains(errs[0].Msg, msg) {
			t.Errorf("%v, want %q\n%s", errs, msg, src)
		}
	}
	if r := one(t, "mustra_fleet: false\n"+plain+"  condition: s\n"); r.Count != nil {
		t.Error("false made a count")
	}
	// Counting endpoints is over the fleet anyway.
	if r := one(t, "mustra_fleet: true\n"+plain+"  timeframe: 5m\n  condition: s | count(Computer) > 3\n"); r.Count.String() != "at least 4 different endpoints within 5m" {
		t.Error(r.Count.String())
	}
}
