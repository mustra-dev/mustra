package yara

import (
	"strings"
	"testing"
)

const eicar = `X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`

func mustCompile(t *testing.T, src string) *Ruleset {
	t.Helper()
	rs, err := Compile(src)
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, src)
	}
	return rs
}

func matches(t *testing.T, src string, data string) bool {
	t.Helper()
	return len(mustCompile(t, src).Scan([]byte(data), ScanOptions{}).Matches) > 0
}

func TestEICAR(t *testing.T) {
	src := `
rule EICAR_Test_File : test eicar {
  meta:
    description = "EICAR test file"
    severity = "critical"
    score = 100
    enabled = true
  strings:
    $s = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE" ascii
  condition:
    $s and filesize < 256
}`
	rs := mustCompile(t, src)
	r := rs.Rules[0]
	if r.Name != "EICAR_Test_File" || strings.Join(r.Tags, ",") != "test,eicar" || r.MetaString("severity") != "critical" || r.MetaString("score") != "100" {
		t.Fatalf("rule metadata: %+v", r)
	}
	if !strings.HasPrefix(r.Source, "rule EICAR_Test_File") || !strings.HasSuffix(r.Source, "}") {
		t.Errorf("source span: %q", r.Source)
	}
	m := rs.Scan([]byte(eicar), ScanOptions{}).Matches
	if len(m) != 1 || len(m[0].Strings) != 1 || m[0].Strings[0].Offset != 28 || m[0].Strings[0].ID != "$s" {
		t.Fatalf("scan: %+v", m)
	}
	if len(rs.Scan([]byte(eicar+strings.Repeat("x", 300)), ScanOptions{}).Matches) != 0 {
		t.Error("filesize bound ignored")
	}
}

func TestTextModifiers(t *testing.T) {
	cases := []struct {
		src, data string
		want      bool
	}{
		{`rule a { strings: $a = "Hello" condition: $a }`, "say hello", false},
		{`rule a { strings: $a = "Hello" nocase condition: $a }`, "say hELLo", true},
		{`rule a { strings: $a = "abc" wide condition: $a }`, "a\x00b\x00c\x00", true},
		{`rule a { strings: $a = "abc" wide condition: $a }`, "abc", false},
		{`rule a { strings: $a = "abc" wide ascii condition: $a }`, "abc", true},
		{`rule a { strings: $a = "ABC" wide nocase condition: $a }`, "a\x00B\x00c\x00", true},
		{`rule a { strings: $a = "cat" fullword condition: $a }`, "concatenate", false},
		{`rule a { strings: $a = "cat" fullword condition: $a }`, "a cat.", true},
		{`rule a { strings: $a = "cat" fullword condition: $a }`, "cat", true},
		{`rule a { strings: $a = "cat" wide fullword condition: $a }`, "x\x00c\x00a\x00t\x00", false},
		{`rule a { strings: $a = "cat" wide fullword condition: $a }`, " \x00c\x00a\x00t\x00", true},
		{`rule a { strings: $a = "q\"\\\x41\t" condition: $a }`, "q\"\\A\t", true},
	}
	for _, c := range cases {
		if got := matches(t, c.src, c.data); got != c.want {
			t.Errorf("%s on %q = %v, want %v", c.src, c.data, got, c.want)
		}
	}
}

func TestHexStrings(t *testing.T) {
	data := "\x4d\x5a\x90\x00\x03\x00\x00\x00\xde\xad\xbe\xef\x01\x02"
	cases := []struct {
		hex  string
		want bool
	}{
		{"4D 5A", true},
		{"4D 5A ?? 00", true},
		{"4D 5? 90", true},
		{"4D ?A 90", true},
		{"4D 5A [2] 03", true},
		{"4D 5A [1-3] 00 00 00", true},
		{"4D 5A [-] EF", true},
		{"4D 5A [10-] EF", false},
		{"4D 5A [9-] EF", true},
		{"4D 5A ( 90 | 91 ) 00", true},
		{"4D 5A ( 91 | 92 ) 00", false},
		{"DE AD ( BE EF | 00 00 ) 01", true},
		{"DE ~AD", false},
		{"DE ~AC BE", true},
		{"DE AD BE EF 01 03", false},
		{"// comment\n DE /* inline */ AD", true},
		{"( DE | 4D ) ( AD | 5A )", true},
	}
	for _, c := range cases {
		src := "rule h { strings: $h = { " + c.hex + " } condition: $h }"
		if got := matches(t, src, data); got != c.want {
			t.Errorf("{ %s } = %v, want %v", c.hex, got, c.want)
		}
	}
	rs := mustCompile(t, "rule h { strings: $h = { 4D 5A [1-3] 00 } condition: $h }")
	m := rs.Scan([]byte(data), ScanOptions{}).Matches
	if len(m) != 1 || m[0].Strings[0].Length != 4 {
		t.Errorf("shortest jump first: %+v", m)
	}
}

func TestRegexStrings(t *testing.T) {
	cases := []struct {
		src, data string
		want      bool
	}{
		{`rule r { strings: $r = /ev(a|i)l\(/ condition: $r }`, "x = eval(y)", true},
		{`rule r { strings: $r = /EVAL/i condition: $r }`, "eval", true},
		{`rule r { strings: $r = /EVAL/ nocase condition: $r }`, "eval", true},
		{`rule r { strings: $r = /a.b/ condition: $r }`, "a\nb", false},
		{`rule r { strings: $r = /a.b/s condition: $r }`, "a\nb", true},
		{`rule r { strings: $r = /[0-9]{3}-[0-9]{4}/ fullword condition: $r }`, "call 555-1234 now", true},
		{`rule r { strings: $r = /[0-9]{3}-[0-9]{4}/ fullword condition: $r }`, "x555-1234", false},
		{`rule r { strings: $r = /a\/b/ condition: $r }`, "a/b", true},
		{`rule r { strings: $r = /[/]x/ condition: $r }`, "/x", true},
	}
	for _, c := range cases {
		if got := matches(t, c.src, c.data); got != c.want {
			t.Errorf("%s on %q = %v, want %v", c.src, c.data, got, c.want)
		}
	}
}

func TestConditions(t *testing.T) {
	strs := `strings: $a1 = "alpha" $a2 = "apple" $b = "beta" $c = "gamma" `
	data := "alpha beta alpha beta alpha ..MZ"
	cases := []struct {
		cond string
		want bool
	}{
		{"$a1 and $b", true},
		{"$a1 and $c", false},
		{"$c or $b", true},
		{"not $c and $b", true},
		{"not ($c or $b)", false},
		{"any of them", true},
		{"all of them", false},
		{"none of ($c)", true},
		{"2 of them", true},
		{"3 of them", false},
		{"1 of ($a*)", true},
		{"all of ($a*)", false},
		{"any of ($a*, $c)", true},
		{"#a1 == 3", true},
		{"#a1 > 3", false},
		{"#b >= 2 and #c == 0", true},
		{"$a1 at 0", true},
		{"$a1 at 1", false},
		{"$b at 6", true},
		{"$b in (0..5)", false},
		{"$b in (0..6)", true},
		{"@a1[2] == 11", true},
		{"@a1 == 0", true},
		{"@a1[9] == 0", false},
		{"not (@a1[9] == 0)", false},
		{"!b[1] == 4", true},
		{"filesize == 32", true},
		{"filesize \\ 2 == 16 and filesize % 5 == 2", true},
		{"uint16(30) == 0x5A4D", true},
		{"uint16be(30) == 0x4D5A", true},
		{"uint8(0) == 0x61 and int8(0) == 97", true},
		{"uint32(100) == 0 or true", true},
		{"uint32(100) == 0 and true", false},
		{"(1 + 2) * 3 == 9 and -1 < 0 and ~0 == -1 and (1 << 4) == 16 and (6 & 3) == 2 and (6 | 1) == 7 and (6 ^ 2) == 4", true},
		{"filesize > 1KB", false},
		{"1MB == 1048576 and 0x10 == 16", true},
		{"true and not false", true},
		{"#a1", true},
		{"#c", false},
	}
	for _, c := range cases {
		src := "rule c { " + strs + " condition: (" + c.cond + ") and ($a1 or $a2 or $b or $c or true) }"
		if got := matches(t, src, data); got != c.want {
			t.Errorf("%s = %v, want %v", c.cond, got, c.want)
		}
	}
}

func TestAnonymousStrings(t *testing.T) {
	src := `rule anon { strings: $ = "one" $ = "two" condition: all of them }`
	if !matches(t, src, "one two") || matches(t, src, "one") {
		t.Error("anonymous strings")
	}
	m := mustCompile(t, src).Scan([]byte("one two"), ScanOptions{}).Matches
	if m[0].Strings[0].ID != "$" {
		t.Errorf("anonymous id shown as %q", m[0].Strings[0].ID)
	}
}

func TestMultipleRulesAndSpans(t *testing.T) {
	src := `// a file of rules
rule one { strings: $a = "x" condition: $a }

rule two : t {
  condition: filesize > 0
}
`
	rs, errs := Parse(src)
	if len(errs) != 0 || len(rs.Rules) != 2 {
		t.Fatalf("%v %v", rs, errs)
	}
	if rs.Rules[1].Source != "rule two : t {\n  condition: filesize > 0\n}" || rs.Rules[1].Line != 4 {
		t.Errorf("span: %q line %d", rs.Rules[1].Source, rs.Rules[1].Line)
	}
	if got := rs.Scan([]byte("x"), ScanOptions{}).Matches; len(got) != 2 {
		t.Errorf("both should match: %+v", got)
	}
}

// Every refusal has a position and a reason, and a broken rule does not
// take its neighbours down with it.
func TestRefusals(t *testing.T) {
	cases := []struct {
		src       string
		line, col int
		msg       string
	}{
		{`import "cuckoo"` + "\nrule a { condition: true }", 1, 1, "import \"cuckoo\": this module is not supported; the ones that are: elf, hash, math, pe"},
		{`include "other.yar"`, 1, 1, "include is not supported"},
		{"rule a {\n condition: pe.is_dll()\n}", 2, 13, "used without import \"pe\""},
		{"rule a {\n condition: other_rule\n}", 2, 13, "can use rules defined above it"},
		{"rule a {\n condition: ext.field\n}", 2, 13, "ext is not a module"},
		{"rule a {\n strings: $a = /x/ wide\n condition: $a\n}", 2, 20, "wide regular expressions"},
		{"rule a {\n strings: $a = { 4D 5A } nocase\n condition: $a\n}", 2, 26, "nocase modifier cannot be used on a hex string"},
		{"rule a {\n strings: $a = /(a)\\1/\n condition: $a\n}", 2, 16, "backreferences"},
		{"rule a {\n strings: $a = /(?=x)/\n condition: $a\n}", 2, 16, "RE2"},
		{"rule a {\n strings: $a = /\\xff/\n condition: $a\n}", 2, 16, "above 0x7F"},
		{"rule a {\n strings: $a = { [2] 4D }\n condition: $a\n}", 2, 16, "cannot start or end with a jump"},
		{"rule a {\n strings: $a = { 4D ( 5A [-] | 00 ) }\n condition: $a\n}", 2, 16, "unbounded jumps"},
		{"rule a {\n strings: $a = { 4G }\n condition: $a\n}", 2, 16, "invalid hex byte"},
		{"rule a {\n strings: $a = \"x\"\n $b = \"y\"\n condition: $a\n}", 3, 2, "$b is not used"},
		{"rule a {\n strings: $a = \"x\"\n $a = \"y\"\n condition: $a\n}", 3, 2, "duplicate string $a"},
		{"rule a {\n condition: $z\n}", 2, 13, "undefined string $z"},
		{"rule a {\n strings: $a = \"x\"\n condition: $a contains \"x\"\n}", 3, 16, "contains works on text values"},
		{"rule a {\n strings: $a = \"x\"\n condition: 50% of them\n}", 3, 15, "percentages"},
		{"rule a {\n strings: $a = \"x\"\n condition: 2 of them\n}", 3, 13, "can never be true"},
		{"rule a {\n strings: $a = \"x\"\n condition: $a + 1\n}", 3, 16, "needs a number on both sides"},
		{"rule a {\n condition: entrypoint == 0\n}", 2, 13, "entrypoint"},
		{"rule a {\n strings: $a = \"unterminated\n condition: $a\n}", 2, 16, "unterminated string"},
		{"rule a {\n strings: $a = \"\\q\"\n condition: $a\n}", 2, 17, "unknown escape"},
		{"rule a {\n strings: $a = \"x\"\n condition: any of ($b*)\n}", 3, 21, "$b* matches no string"},
		{"rule a {\n strings: $a = \"x\"\n condition: $a\n", 4, 1, "expected }"},
		{"rule a { condition: true }\nrule a { condition: true }", 2, 1, "duplicate rule name"},
		{"rule a {\n strings: $a = \"x\"\n condition: #a in (0..5)\n}", 3, 16, "in (range) is not supported"},
	}
	for _, c := range cases {
		_, errs := Parse(c.src)
		if len(errs) == 0 {
			t.Errorf("accepted:\n%s", c.src)
			continue
		}
		e := errs[0]
		if e.Line != c.line || e.Col != c.col || !strings.Contains(e.Msg, c.msg) {
			t.Errorf("%q\n got line %d col %d: %s\nwant line %d col %d: …%s…", c.src, e.Line, e.Col, e.Msg, c.line, c.col, c.msg)
		}
	}
}

func TestRecoveryAfterBrokenRule(t *testing.T) {
	src := `rule good1 { condition: true }
rule broken {
  strings: $a = "x" xor nocase
  condition: $a
}
rule good2 { strings: $b = "y" condition: $b }`
	rs, errs := Parse(src)
	if len(errs) != 1 || errs[0].Rule != "broken" || errs[0].Line != 3 {
		t.Fatalf("errors: %v", errs)
	}
	if len(rs.Rules) != 2 || rs.Rules[0].Name != "good1" || rs.Rules[1].Name != "good2" {
		t.Fatalf("rules kept: %+v", rs.Rules)
	}
	if _, err := Compile(src); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("Compile: %v", err)
	}
}

func TestMatchCapAndOverlap(t *testing.T) {
	rs := mustCompile(t, `rule o { strings: $a = "aa" condition: #a == 3 }`)
	if len(rs.Scan([]byte("aaaa"), ScanOptions{}).Matches) != 1 {
		t.Error("text matches should overlap as libyara's do")
	}
	big := strings.Repeat("a", MaxMatchesPerString+50)
	rs = mustCompile(t, `rule o { strings: $a = "a" condition: #a == 10000 }`)
	m := rs.Scan([]byte(big), ScanOptions{MaxStrings: 3, MaxData: 1}).Matches
	if len(m) != 1 || len(m[0].Strings) != 3 {
		t.Errorf("cap: %+v", m)
	}
}

func TestPrintable(t *testing.T) {
	if got := Printable([]byte("ab\x00\\\xff")); got != `ab\x00\x5c\xff` {
		t.Errorf("got %q", got)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(`rule a { strings: $a = { 4D 5A [1-4] ( 00 | 01 ) } $b = /x+/ condition: $a and #b > 1 }`)
	f.Add(`rule b : t { meta: x = -1 condition: uint16(0) == 0x5A4D }`)
	f.Add("import \"pe\"\nimport \"math\"\nprivate rule p { condition: pe.is_pe }\nglobal rule g { condition: filesize < 1MB }\n" +
		"rule c { strings: $a = \"x\" condition: p and for any i in (1..#a) : (@a[i] < 5) and math.entropy(0, filesize) > 1.5 }\n" +
		"rule d { condition: any of (c, p*) or for any s in pe.sections : (s.name matches /t/i) }")
	f.Add(`rule e { strings: $ = "a" condition: for all of them : (# > 1 and @[2] < 9 and $ in (0..3)) or for none s in ("a","b") : (s == "a") }`)
	f.Fuzz(func(t *testing.T, src string) {
		rs, _ := Parse(src)
		rs.Scan([]byte("MZ\x90\x00xxxx"), ScanOptions{})
		for _, r := range rs.Rules {
			// What is stored and sent to endpoints must compile there.
			one, err := Compile(r.Source)
			if err != nil || one.Only(r.Name) == nil || one.Only(r.Name).Rules[0].Level() != r.Level() {
				t.Fatalf("the source of %s does not stand on its own: %v\n%s", r.Name, err, r.Source)
			}
		}
	})
}
