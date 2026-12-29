package yara

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func names(m []Match) []string {
	out := []string{}
	for _, x := range m {
		out = append(out, x.Rule)
	}
	return out
}

func scanNames(t *testing.T, src, data string) []string {
	t.Helper()
	res := mustCompile(t, src).Scan([]byte(data), ScanOptions{})
	if len(res.NotEvaluated) > 0 {
		t.Errorf("not evaluated: %+v", res.NotEvaluated)
	}
	return names(res.Matches)
}

const allModules = "import \"pe\"\nimport \"elf\"\nimport \"math\"\nimport \"hash\"\n"

// The wanted answers are libyara's (4.5.4), on this same data.
const loopData = "..dummy1....dummy2..dummy1....dummy2..dummy1....dummy2..foo..foo"

// The loops of "Iterating over string occurrences", "Applying the same
// condition to many strings" and "Iterators" in the YARA documentation,
// and what lies at their edges.
func TestLoops(t *testing.T) {
	for cond, want := range map[string]bool{
		`for all i in (1,2,3) : ( @a[i] + 10 == @b[i] )`:                            true,
		`for all i in (1..3) : ( @a[i] + 10 == @b[i] )`:                             true,
		`for all i in (1..4) : ( @a[i] + 10 == @b[i] )`:                             false,
		`for all i in (1..#a) : ( @a[i] < 100 )`:                                    true,
		`for any i in (1..#a) : ( @a[i] < 3 )`:                                      true,
		`for 2 i in (1..#a) : ( @a[i] < 3 )`:                                        false,
		`for 2 i in (1..#a) : ( @a[i] < 30 )`:                                       true,
		`for none i in (1..#a) : ( @a[i] > 100 )`:                                   true,
		`for any of ($a,$b,$c) : ( $ at 2 )`:                                        true,
		`for 2 of ($a,$b,$c) : ( $ at 2 )`:                                          false,
		`for any of ($a,$b,$c) : ( $ )`:                                             true,
		`for all of them : ( # > 1 )`:                                               true,
		`for all of them : ( # > 2 )`:                                               false,
		`for all of ($a*) : ( @ < @b )`:                                             true,
		`for all of ($a,$b) : ( ! == 6 and @[2] > 19 )`:                             true,
		`for any of them : ( $ in (0..5) )`:                                         true,
		`for any of them : ( for any i in (1..#) : ( @[i] > 60 ) )`:                 true,
		`for any s in ("71b36345516e076a0663e0bea97759e4", "foo") : ( s == "foo" )`: true,
		// A loop that never runs is false, whatever it asks for.
		`for all i in (3..#c) : ( true )`:  false,
		`for none i in (3..#c) : ( true )`: false,
		// 0 is "none", not "at least 0".
		`for 0 i in (1..3) : ( i == 2 )`: false,
		`for 0 i in (1..3) : ( i == 9 )`: true,
		`0 of them`:                      false,
		`0 of ($d)`:                      true,
		`(#d) of them`:                   false,
		// Nested loops see the outer variable.
		`for any i in (1..3) : ( for any j in (1..3) : ( i * j == 9 ) )`:       true,
		`for (1 + 1) i in (1..3) : ( i > 1 )`:                                  true,
		`for any i in (9223372036854775806..9223372036854775807) : ( i == 0 )`: false,
	} {
		src := `rule r { strings: $a = "dummy1" $b = "dummy2" $c = "foo" condition: ` + cond + ` or ($a and $b and $c and false) }`
		if strings.Contains(cond, "d)") {
			src = strings.Replace(src, " condition:", ` $d = "nothere" condition:`, 1)
			src = strings.Replace(src, "false)", "false and $d)", 1)
		}
		if strings.Contains(cond, "them") {
			src = strings.Replace(src, " or ($a and $b and $c and false)", "", 1)
			src = strings.Replace(src, "(#d) of them", "(#d) of them and none of ($d)", 1)
		}
		if got := len(scanNames(t, src, loopData)) > 0; got != want {
			t.Errorf("%s: got %v, want %v", cond, got, want)
		}
	}
}

// The operators on undefined values, decimals and texts, checked against
// libyara.
func TestValues(t *testing.T) {
	for cond, want := range map[string]bool{
		`uint8(1000) == 1 or true`: true,
		// "and" and "or" take undefined for false; every other operator,
		// "not" included, passes it on.
		`not (uint8(1000) == 1 and true)`: true,
		`not (uint8(1000) == 1 or false)`: true,
		`not uint8(1000) == 1`:            false,
		`defined uint8(1000)`:             false,
		`defined uint8(0)`:                true,
		`not defined pe.entry_point`:      true,
		`1.5`:                             true,
		`0.0`:                             false,
		`5 \ 2 == 2`:                      true,
		`5.0 \ 2 == 2.5`:                  true,
		`1 == 1.0`:                        true,
		`1 << 64 == 0`:                    true,
		`1 \ (filesize - filesize) == 0`:  false,
		`"foobar" contains "oba"`:         true,
		`"FooBar" contains "oba"`:         false,
		`"FooBar" icontains "oba"`:        true,
		`"FooBar" startswith "foo"`:       false,
		`"FooBar" istartswith "foo"`:      true,
		`"FooBar" endswith "Bar"`:         true,
		`"FooBar" iendswith "BAR"`:        true,
		`"FooBar" iequals "foobar"`:       true,
		`"foo" matches /^F/`:              false,
		`"foo" matches /^F/i`:             true,
		`"a\x00b" contains "b"`:           true,
		`"abc" < "abd"`:                   true,
		`""`:                              false,
	} {
		if got := len(scanNames(t, allModules+"rule r { condition: "+cond+" }", "some data")) > 0; got != want {
			t.Errorf("%s: got %v, want %v", cond, got, want)
		}
	}
}

// "Referencing other rules", "Global rules" and "Private rules" in the YARA
// documentation.
func TestRuleReferences(t *testing.T) {
	const two = "rule Rule1 { strings: $a = \"dummy1\" condition: $a }\n"
	const second = "rule Rule2 { strings: $a = \"dummy2\" condition: $a and Rule1 }\n"
	const set = "rule Rule2 { strings: $a = \"dummy2\" condition: $a }\n" +
		"rule MainRule { strings: $a = \"dummy2\" condition: any of (Rule*) or ($a and false) }\n"
	const limit = "global rule SizeLimit { condition: filesize < 10 }\n"
	for _, c := range []struct {
		name, src, data string
		want            []string
	}{
		{"reference", two + second, "dummy1 dummy2", []string{"Rule1", "Rule2"}},
		{"reference false", two + second, "dummy2", nil},
		{"set", two + set, "dummy1", []string{"Rule1", "MainRule"}},
		{"set false", two + set, "nothing", nil},
		{"none of", "rule a { condition: false }\nrule b { condition: none of (a*) }", "x", []string{"b"}},
		{"private", "private " + two + second, "dummy1 dummy2", []string{"Rule2"}},
		{"global true", limit + two, "dummy1", []string{"SizeLimit", "Rule1"}},
		{"global false", limit + two, "dummy1 and more than ten", nil},
		// A global rule counts for the rules in front of it as well.
		{"global after", two + limit, "dummy1 and more than ten", nil},
		{"private global", "private " + limit + two, "dummy1", []string{"Rule1"}},
		{"global private", "global private rule G { condition: filesize < 10 }\n" + two, "dummy1 and more than ten", nil},
		{"global with reference", two + "global rule G { condition: not Rule1 }\nrule b { condition: true }", "dummy1", nil},
	} {
		if got := scanNames(t, c.src, c.data); !slices.Equal(got, append([]string{}, c.want...)) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
		// Each rule's stored text gives the same answer on its own.
		for _, r := range mustCompile(t, c.src).Rules {
			one := mustCompile(t, r.Source).Only(r.Name).Scan([]byte(c.data), ScanOptions{})
			if (len(one.Matches) == 1) != slices.Contains(c.want, r.Name) {
				t.Errorf("%s: %s alone: %+v\n%s", c.name, r.Name, one, r.Source)
			}
			if r.Level() != Level && (len(r.uses) > 0 || strings.Contains(c.src, "global")) {
				t.Errorf("%s: %s has level %d", c.name, r.Name, r.Level())
			}
		}
	}
}

func TestSourceStandsAlone(t *testing.T) {
	rs := mustCompile(t, `import "math"
import "hash"
private rule unused { condition: true }
private rule small { condition: filesize < 1MB }
rule plain { condition: true }
rule uses : tag {
  condition: small and math.entropy(0, filesize) > 1.0
}`)
	if got := rs.Rules[0].Source; got != "rule plain { condition: true }" || rs.Rules[0].Level() != 1 {
		t.Errorf("a rule that depends on nothing is stored as written: %q, level %d", got, rs.Rules[0].Level())
	}
	want := "import \"math\"\n\nprivate rule small { condition: filesize < 1MB }\n\nrule uses : tag {\n  condition: small and math.entropy(0, filesize) > 1.0\n}"
	if got := rs.Rules[1].Source; got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if got := rs.Unused(); !slices.Equal(got, []string{"unused"}) {
		t.Errorf("unused: %v", got)
	}
}

func TestReferenceRefusals(t *testing.T) {
	for _, c := range []struct{ src, msg string }{
		{"rule a { condition: b }\nrule b { condition: true }", "unknown identifier b"},
		{"rule a { condition: a }", "unknown identifier a"},
		{"rule a { condition: any of (b*) }", "matches no rule defined above"},
		// This one is in the documentation: a2 would be left out of the set.
		{"rule a1 { condition: true }\nrule x { condition: 1 of (a*) }\nrule a2 { condition: true }", "a* above stands for the rules defined before it"},
		{"rule bad { condition: entrypoint }\nrule b { condition: bad }", "entrypoint"},
		{"rule a { condition: true }\nrule b { strings: $a = \"x\" condition: any of ($a, a) }", "expected a string name"},
		{"rule a { condition: true }\nrule b { strings: $a = \"x\" condition: for any of (a) : ($a) }", "goes over strings"},
		{"private rule a { condition: true }", "every rule here is private"},
		{"rule a { condition: for any i in (1..2) : ( for any i in (1..2) : (true) ) }", "already in use"},
		{"rule a { strings: $a = \"x\" condition: for any of them : ( for any of them : ($) ) }", "inside another one"},
		{"rule a { strings: $a = \"x\" condition: $a and # > 1 }", "needs a string name after it"},
		{"rule a { condition: for any i in (1.5, 2.5) : (true) }", "whole numbers or all texts"},
		{"rule a { condition: for any i in (1, \"a\") : (true) }", "whole numbers or all texts"},
		{"rule a { condition: for any i, j in (1..2) : (true) }", "needs 1 variable"},
		{"rule a { condition: i > 1 }", "unknown identifier i"},
		{"rule a { condition: 1.5 & 1 }", "needs whole numbers"},
		{"rule a { condition: \"a\" == 1 }", "compares a text with a number"},
		{"rule a { strings: $a = \"x\" condition: $a contains \"x\" }", "contains works on text values"},
		{"rule a { condition: \"a\" matches \"a\" }", "matches needs a regular expression"},
		{"rule a { condition: /a/ }", "expected a condition, found a regular expression"},
		{"rule a { condition: " + strings.Repeat("(", 5000) + "true" + strings.Repeat(")", 5000) + " }", "nested more than"},
		{"rule a { condition: " + strings.Repeat("not ", 100000) + "true }", "nested more than"},
		{"rule a { condition: 1" + strings.Repeat("+1", 100000) + " == 1 }", "more than 5000 operators"},
		{"rule a { condition: filesize > 9223372036854775807KB }", "too large"},
	} {
		if _, err := Compile(c.src); err == nil || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%.120s\n got %v\nwant …%s…", c.src, err, c.msg)
		}
	}
}

// A rule cannot quietly lose something it depends on.
func TestRefusalsSpread(t *testing.T) {
	rs, errs := Parse("rule bad { condition: entrypoint }\nrule uses { condition: bad }\nrule fine { condition: true }")
	if len(rs.Rules) != 1 || rs.Rules[0].Name != "fine" || len(errs) != 2 || !strings.Contains(errs[1].Msg, "uses the rule bad, which was refused") {
		t.Errorf("%v %v", rs.Rules, errs)
	}
	rs, errs = Parse("rule a { condition: true }\nglobal rule bad { condition: entrypoint }\nrule b { condition: true }")
	if len(rs.Rules) != 0 || len(errs) != 3 || !strings.Contains(errs[1].Msg, "applies to every rule") {
		t.Errorf("%v %v", rs.Rules, errs)
	}
	var many strings.Builder
	for i := range maxUses + 1 {
		fmt.Fprintf(&many, "rule d%d { condition: true }\n", i)
	}
	rs, errs = Parse(many.String() + "rule all_of { condition: all of (d*) }")
	if len(rs.Rules) != maxUses+1 || len(errs) != 1 || !strings.Contains(errs[0].Msg, "at most 100") {
		t.Errorf("%d rules, %v", len(rs.Rules), errs)
	}
}

// Running out of steps is reported, and never as "no match": not for the
// rule itself, not for "not rule", and not for rules under a global one.
func TestStepBudget(t *testing.T) {
	const slow = `for all i in (0..100000000000) : ( i >= 0 )`
	start := time.Now()
	for _, c := range []struct{ src, want string }{
		{"rule r { condition: " + slow + " }", "r: its condition takes too many steps here"},
		{"rule r { condition: not " + slow + " }", "r: its condition takes too many steps here"},
		{"rule r { condition: for all i in (0..1000000) : ( for all j in (0..1000000) : ( true ) ) }", "r: its condition takes too many steps here"},
		{"private rule p { condition: " + slow + " }\nrule r { condition: not p }", "r: it uses the rule p, which could not be evaluated"},
		{"private global rule g { condition: " + slow + " }\nrule r { condition: true }\nrule f { condition: false }",
			"r: the global rule g could not be evaluated: its condition takes too many steps here"},
		{`rule r { strings: $a = { 00 [0-100000] 01 [0-100000] 02 } condition: not $a }`, "r: " + reasonHex},
	} {
		res := mustCompile(t, c.src).Scan(make([]byte, 1<<20), ScanOptions{})
		if len(res.Matches) != 0 || len(res.NotEvaluated) != 1 || res.NotEvaluated[0].Rule+": "+res.NotEvaluated[0].Reason != c.want {
			t.Errorf("%s\n got %+v\nwant %s", c.src, res, c.want)
		}
	}
	if d := time.Since(start); d > 30*time.Second {
		t.Errorf("took %s", d)
	}
	// What is already decided stays decided.
	res := mustCompile(t, "rule r { condition: true or "+slow+" }").Scan(nil, ScanOptions{})
	if len(res.Matches) != 1 {
		t.Errorf("%+v", res)
	}
	// A leading wildcard on a large file is slow, not undecidable.
	big := make([]byte, 32<<20)
	big[len(big)-1] = 0x5A
	res = mustCompile(t, "rule r { strings: $a = { ?? 5A } condition: $a }").Scan(big, ScanOptions{})
	if len(res.Matches) != 1 {
		t.Errorf("%+v", res)
	}
}

func TestStop(t *testing.T) {
	calls := 0
	res := mustCompile(t, "rule r { condition: for all i in (0..100000000000) : ( i >= 0 ) }").
		Scan(nil, ScanOptions{Stop: func() bool { calls++; return calls > 3 }})
	if len(res.NotEvaluated) != 1 || res.NotEvaluated[0].Reason != ReasonStopped {
		t.Errorf("%+v", res)
	}
}

func TestMemoryScan(t *testing.T) {
	const base = 0x7f0000001000
	mem := []byte(strings.Repeat("\x00", 4096) + "needle one, needle two" + strings.Repeat("\x00", 4096) + "MZ")
	read := func(addr uint64, b []byte) bool {
		if addr < base || addr+uint64(len(b)) > base+uint64(len(mem)) {
			return false
		}
		copy(b, mem[addr-base:])
		return true
	}
	src := `import "hash"
private rule helper { strings: $a = "needle" fullword condition: #a == 2 }
rule both { condition: helper }
rule at_address { strings: $a = "needle" condition: for any i in (1..#a) : ( uint8(@a[i] + 7) == 0x74 ) }
rule no_size { condition: filesize > 0 or not filesize > 0 }
rule digest { strings: $a = "needle two" condition: hash.md5(@a, 6) == hash.md5("needle") }`
	for _, step := range []int{4097, 100, 13, len(mem)} {
		var sets []*Ruleset
		for _, r := range mustCompile(t, src).Rules {
			sets = append(sets, mustCompile(t, r.Source).Only(r.Name))
		}
		m := NewMemoryScan(sets, read)
		for at := 0; at < len(mem); at += step {
			lead := min(at, 2)
			end := min(at+step+64, len(mem))
			m.Window(int64(base+at-lead), mem[at-lead:end], lead, min(step, len(mem)-at), nil)
		}
		var got []string
		for _, res := range m.Finish(ScanOptions{}) {
			got = append(got, names(res.Matches)...)
			for _, x := range res.Matches {
				for _, s := range x.Strings {
					if s.Data != nil || s.Offset < base+4096 {
						t.Errorf("%s: %+v", x.Rule, s)
					}
				}
			}
		}
		if !slices.Equal(got, []string{"both", "at_address", "digest"}) {
			t.Errorf("windows of %d: %v", step, got)
		}
	}
	if mustCompile(t, src).ReadsFile() || !mustCompile(t, "import \"pe\"\nprivate rule a { condition: pe.is_pe }\nrule b { condition: a }").ReadsFile() {
		t.Error("ReadsFile")
	}
}

// A rule without strings of its own says where the rules it uses matched.
func TestStringsOfUsedRules(t *testing.T) {
	rs, errs := Parse(`private rule inner { strings: $a = "needle" condition: $a }
private rule other { strings: $b = "absent" condition: $b }
rule middle { condition: inner or other }
rule outer { condition: middle }`)
	if len(errs) != 0 {
		t.Fatal(errs)
	}
	res := rs.Only("outer").Scan([]byte("a needle"), ScanOptions{MaxStrings: 5, MaxData: 10})
	if len(res.Matches) != 1 || len(res.Matches[0].Strings) != 1 || res.Matches[0].Strings[0].ID != "inner $a" || res.Matches[0].Strings[0].Offset != 2 {
		t.Errorf("%+v", res)
	}
	if res := rs.Scan([]byte("a needle"), ScanOptions{MaxStrings: 5}); len(res.Matches) != 2 {
		t.Errorf("private rules are reported: %+v", res)
	}
}
