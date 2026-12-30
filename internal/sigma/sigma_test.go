package sigma

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"
)

func one(t *testing.T, src string) *Rule {
	t.Helper()
	rules, errs := Parse(src)
	if len(errs) > 0 {
		t.Fatalf("parse: %v\n%s", errs[0], src)
	}
	if len(rules) != 1 {
		t.Fatalf("want one rule, got %d", len(rules))
	}
	return rules[0]
}

func proc(fields map[string]string) Event {
	return Event{Kind: "process", OS: "linux", Fields: fields}
}

const testRule = `title: mustra sigma test
id: 0b0b0b0b-0000-4000-8000-000000000001
status: test
level: high
tags: [attack.execution, attack.t1059]
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    CommandLine|contains: 'mustra-sigma-test'
  condition: selection
`

func TestBasicProcessRule(t *testing.T) {
	r := one(t, testRule)
	if r.Title != "mustra sigma test" || r.Level != "high" || r.Kind != "process" || len(r.Tags) != 2 || r.Fields[0] != "CommandLine" {
		t.Fatalf("metadata: %+v", r)
	}
	if !r.Match(proc(map[string]string{"CommandLine": "sh -c 'echo MUSTRA-SIGMA-TEST'"})) {
		t.Error("case-insensitive contains should match")
	}
	if r.Match(proc(map[string]string{"CommandLine": "echo hello"})) {
		t.Error("matched unrelated command line")
	}
	if r.Match(Event{Kind: "process", OS: "windows", Fields: map[string]string{"CommandLine": "mustra-sigma-test"}}) {
		t.Error("a linux rule matched a windows event")
	}
	if !r.Match(Event{Kind: "process", Fields: map[string]string{"CommandLine": "mustra-sigma-test"}}) {
		t.Error("an event with no OS should not be filtered by product")
	}
	if r.Match(Event{Kind: "file", OS: "linux", Fields: map[string]string{"CommandLine": "mustra-sigma-test"}}) {
		t.Error("matched another event kind")
	}
}

func TestModifiersAndConditions(t *testing.T) {
	cases := []struct {
		detection string
		fields    map[string]string
		want      bool
	}{
		{"sel:\n    Image|endswith: '/curl'\n  condition: sel", map[string]string{"Image": "/usr/bin/curl"}, true},
		{"sel:\n    Image|startswith: '/usr/'\n  condition: sel", map[string]string{"Image": "/bin/curl"}, false},
		{"sel:\n    Image: '/usr/bin/curl'\n  condition: sel", map[string]string{"Image": "/USR/bin/curl"}, true},
		{"sel:\n    Image|cased: '/usr/bin/curl'\n  condition: sel", map[string]string{"Image": "/USR/bin/curl"}, false},
		{"sel:\n    Image: '*/c?rl'\n  condition: sel", map[string]string{"Image": "/usr/bin/curl"}, true},
		{"sel:\n    Image: 'c\\*rl'\n  condition: sel", map[string]string{"Image": "c*rl"}, true},
		{"sel:\n    Image: 'c\\*rl'\n  condition: sel", map[string]string{"Image": "curl"}, false},
		{"sel:\n    CommandLine|contains|all: ['-o', 'http']\n  condition: sel", map[string]string{"CommandLine": "curl -o x http://a"}, true},
		{"sel:\n    CommandLine|contains|all: ['-o', 'http']\n  condition: sel", map[string]string{"CommandLine": "curl http://a"}, false},
		{"sel:\n    CommandLine|contains: ['wget', 'curl']\n  condition: sel", map[string]string{"CommandLine": "wget x"}, true},
		{"sel:\n    CommandLine|re: '^curl .*\\|\\s*sh$'\n  condition: sel", map[string]string{"CommandLine": "curl x | sh"}, true},
		{"sel:\n    CommandLine|re: '^CURL'\n  condition: sel", map[string]string{"CommandLine": "curl x"}, false},
		{"sel:\n    CommandLine|re|i: '^CURL'\n  condition: sel", map[string]string{"CommandLine": "curl x"}, true},
		{"sel:\n    ProcessId|gt: 100\n  condition: sel", map[string]string{"ProcessId": "101"}, true},
		{"sel:\n    ProcessId|lte: 100\n  condition: sel", map[string]string{"ProcessId": "101"}, false},
		{"sel:\n    ProcessId: 42\n  condition: sel", map[string]string{"ProcessId": "42"}, true},
		{"sel:\n    ParentImage: null\n  condition: sel", map[string]string{"Image": "x"}, true},
		{"sel:\n    ParentImage: null\n  condition: sel", map[string]string{"ParentImage": "x"}, false},
		{"sel:\n    ParentImage|exists: true\n  condition: sel", map[string]string{"ParentImage": "x"}, true},
		{"sel:\n    ParentImage|exists: false\n  condition: sel", map[string]string{"ParentImage": "x"}, false},
		{"sel:\n    CommandLine|windash|contains: ' -enc '\n  condition: sel", map[string]string{"CommandLine": "powershell /enc AAA"}, true},
		{"sel:\n    CommandLine|windash|contains: ' -enc '\n  condition: sel", map[string]string{"CommandLine": "powershell \u2013enc AAA"}, true},
		{"sel:\n    CommandLine|base64|contains: 'http://'\n  condition: sel", map[string]string{"CommandLine": "x " + base64.StdEncoding.EncodeToString([]byte("http://"))}, true},
		{"sel:\n    CommandLine|base64offset|contains: 'Invoke-Mimikatz'\n  condition: sel", map[string]string{"CommandLine": "-e " + base64.StdEncoding.EncodeToString([]byte("xx Invoke-Mimikatz yy"))}, true},
		{"sel:\n    CommandLine|base64offset|contains: 'Invoke-Mimikatz'\n  condition: sel", map[string]string{"CommandLine": "-e " + base64.StdEncoding.EncodeToString([]byte("x Invoke-Mimikatz"))}, true},
		{"sel:\n    CommandLine|wide|base64offset|contains: 'IEX'\n  condition: sel", map[string]string{"CommandLine": base64.StdEncoding.EncodeToString([]byte("I\x00E\x00X\x00"))}, true},
		{"a:\n    Image|endswith: '/sh'\n  b:\n    CommandLine|contains: 'nc '\n  condition: a and not b", map[string]string{"Image": "/bin/sh", "CommandLine": "sh -i"}, true},
		{"a:\n    Image|endswith: '/sh'\n  b:\n    CommandLine|contains: 'nc '\n  condition: a and not b", map[string]string{"Image": "/bin/sh", "CommandLine": "nc -e"}, false},
		{"sel_a:\n    Image: x\n  sel_b:\n    Image: y\n  condition: 1 of sel_*", map[string]string{"Image": "y"}, true},
		{"sel_a:\n    Image: x\n  sel_b:\n    Image: y\n  condition: all of sel_*", map[string]string{"Image": "y"}, false},
		{"sel_a:\n    Image: x\n  sel_b:\n    User: y\n  condition: all of them", map[string]string{"Image": "x", "User": "y"}, true},
		{"sel_a:\n    Image: x\n  _filter:\n    User: y\n  condition: all of them", map[string]string{"Image": "x"}, true},
		{"a:\n    Image: x\n  b:\n    Image: y\n  c:\n    User: z\n  condition: (a or b) and c", map[string]string{"Image": "y", "User": "z"}, true},
		{"a:\n    Image: x\n  b:\n    Image: y\n  c:\n    User: z\n  condition: a or b and c", map[string]string{"Image": "y"}, false},
		{"a:\n    Image: x\n  b:\n    Image: y\n  condition: [a, b]", map[string]string{"Image": "y"}, true},
		{"sel:\n    - Image: x\n    - User: root\n  condition: sel", map[string]string{"User": "root"}, true},
		{"sel:\n    Image: x\n    User: root\n  condition: sel", map[string]string{"User": "root"}, false},
		{"kw:\n    - 'evil-thing'\n    - 'bad'\n  condition: kw", map[string]string{"CommandLine": "run EVIL-thing now"}, true},
		{"kw:\n    - 'evil-thing'\n  condition: kw", map[string]string{"CommandLine": "nothing"}, false},
		{"sel:\n    CommandLine|contains: 'a*b'\n  condition: sel", map[string]string{"CommandLine": "xx aQQb yy"}, true},
		{"sel:\n    CommandLine|startswith: 'a?c'\n  condition: sel", map[string]string{"CommandLine": "abcdef"}, true},
	}
	for _, c := range cases {
		src := "title: t\nlogsource:\n  category: process_creation\ndetection:\n  " + c.detection + "\n"
		r := one(t, src)
		if got := r.Match(proc(c.fields)); got != c.want {
			t.Errorf("%s\n on %v = %v, want %v", c.detection, c.fields, got, c.want)
		}
	}
}

func TestOtherCategories(t *testing.T) {
	net := one(t, "title: n\nlogsource:\n  category: network_connection\ndetection:\n  sel:\n    DestinationPort: 4444\n    DestinationIp|cidr: 203.0.113.0/24\n    Initiated: 'true'\n  condition: sel\n")
	if !net.Match(Event{Kind: "network", Fields: map[string]string{"DestinationPort": "4444", "DestinationIp": "203.0.113.9", "Initiated": "true"}}) {
		t.Error("network rule")
	}
	if net.Match(Event{Kind: "network", Fields: map[string]string{"DestinationPort": "4444", "DestinationIp": "198.51.100.1", "Initiated": "true"}}) {
		t.Error("cidr outside range matched")
	}
	fe := one(t, "title: f\nlogsource:\n  category: file_event\n  product: linux\ndetection:\n  sel:\n    TargetFilename|startswith: '/etc/cron.d/'\n  condition: sel\n")
	if !fe.Match(Event{Kind: "file", Op: "create", OS: "linux", Fields: map[string]string{"TargetFilename": "/etc/cron.d/evil"}}) {
		t.Error("file_event create")
	}
	if fe.Match(Event{Kind: "file", Op: "remove", OS: "linux", Fields: map[string]string{"TargetFilename": "/etc/cron.d/evil"}}) {
		t.Error("file_event should not match a removal")
	}
	reg := one(t, "title: r\nlogsource:\n  category: registry_set\n  product: windows\ndetection:\n  sel:\n    TargetObject|contains: '\\CurrentVersion\\Run'\n  condition: sel\n")
	if reg.Kind != "registry" || !reg.Match(Event{Kind: "registry", Op: "set", OS: "windows", Fields: map[string]string{"TargetObject": `HKLM\Software\Microsoft\Windows\CurrentVersion\Run\x`}}) {
		t.Error("registry_set")
	}
	if reg.Match(Event{Kind: "registry", Op: "set", OS: "darwin", Fields: map[string]string{"TargetObject": `\CurrentVersion\Run`}}) {
		t.Error("windows-only category matched a mac")
	}
	dns := one(t, "title: d\nlogsource:\n  category: dns_query\ndetection:\n  sel:\n    QueryName|endswith: '.onion'\n  condition: sel\n")
	if !dns.Match(Event{Kind: "dns", OS: "windows", Fields: map[string]string{"QueryName": "abc.onion"}}) {
		t.Error("dns")
	}
}

func TestMultipleDocuments(t *testing.T) {
	src := testRule + "---\n" + strings.Replace(testRule, "mustra sigma test", "second", 1) + "\n---\n# just a comment\n"
	rules, errs := Parse(src)
	if len(errs) != 0 || len(rules) != 2 {
		t.Fatalf("%d rules, errors %v", len(rules), errs)
	}
	if rules[1].Title != "second" || rules[1].Line != 14 || !strings.HasPrefix(rules[1].Source, "title: second") {
		t.Errorf("second doc: %q line %d", rules[1].Title, rules[1].Line)
	}
}

func TestRefusals(t *testing.T) {
	base := "title: t\nlogsource:\n  category: process_creation\ndetection:\n"
	cases := []struct {
		src       string
		line, col int
		msg       string
	}{
		{"title: t\nlogsource:\n  category: antivirus\ndetection:\n  sel:\n    Image: x\n  condition: sel\n", 3, 13, "does not collect logsource category \"antivirus\""},
		{"title: t\nlogsource:\n  product: linux\n  service: cups\ndetection:\n  sel:\n    a: x\n  condition: sel\n", 4, 12, "service \"cups\" of linux"},
		{"title: t\nlogsource:\n  product: linux\ndetection:\n  sel:\n    a: x\n  condition: sel\n", 3, 3, "logsource needs a category"},
		{"title: t\nlogsource:\n  category: registry_set\n  product: linux\ndetection:\n  sel:\n    TargetObject: x\n  condition: sel\n", 4, 12, "only on windows"},
		{"title: t\nlogsource:\n  category: process_creation\n  product: aws\ndetection:\n  sel:\n    Image: x\n  condition: sel\n", 4, 12, "not an operating system"},
		{base + "  sel:\n    Hashes|contains: 'MD5='\n  condition: sel\n", 6, 5, "field \"Hashes\" is not in mustra's process events"},
		{base + "  sel:\n    Image|fieldref: x\n  condition: sel\n", 6, 11, "modifier \"fieldref\" is not supported"},
		{base + "  sel:\n    Image|contains|endswith: x\n  condition: sel\n", 6, 20, "cannot be combined"},
		{base + "  sel:\n    Image|wide: x\n  condition: sel\n", 6, 5, "only supported directly before base64"},
		{base + "  sel:\n    Image|re: '(a)\\1'\n  condition: sel\n", 6, 15, "RE2"},
		{base + "  sel:\n    Image: x\n  condition: sel | count() > 5\n", 7, 14, "needs a timeframe"},
		{base + "  sel:\n    Image: x\n  timeframe: 5m\n  condition: sel\n", 7, 14, "only for a condition that counts"},
		{base + "  sel:\n    Image: x\n  condition: sel and other\n", 7, 22, "\"other\" is not a search identifier"},
		{base + "  sel:\n    Image: x\n  condition: 1 of filter*\n", 7, 19, "matches no search identifier"},
		{base + "  sel:\n    Image: x\n  condition: (sel\n", 7, 14, "unbalanced"},
		{base + "  sel:\n    Image: x\n  condition: 'sel and'\n", 7, 22, "ends early"},
		{base + "  sel:\n    Image: x\n", 5, 3, "needs a condition"},
		{"title: t\naction: global\nlogsource:\n  category: process_creation\n", 2, 9, "rule collections"},
		{"logsource:\n  category: process_creation\ndetection:\n  sel:\n    Image: x\n  condition: sel\n", 1, 1, "needs a title"},
		{base + "  sel:\n    Image|cidr: notanet\n  condition: sel\n", 6, 17, "not a CIDR"},
		{base + "  sel: [\n", 5, 1, "not valid YAML"},
		{base + "  sel:\n    Image|i: x\n  condition: sel\n", 6, 5, "only apply to re"},
		{base + "  sel:\n    Image: x\n  condition: sel*\n", 7, 14, "needs \"1 of\""},
	}
	for _, c := range cases {
		_, errs := Parse(c.src)
		if len(errs) == 0 {
			t.Errorf("accepted:\n%s", c.src)
			continue
		}
		e := errs[0]
		if e.Line != c.line || e.Col != c.col || !strings.Contains(e.Msg, c.msg) {
			t.Errorf("%s\n got line %d col %d: %s\nwant line %d col %d: …%s…", c.src, e.Line, e.Col, e.Msg, c.line, c.col, c.msg)
		}
	}
}

func TestErrorsInLaterDocumentsCarryFileLines(t *testing.T) {
	src := testRule + "---\ntitle: broken\nlogsource:\n  category: antivirus\ndetection:\n  sel:\n    Image: x\n  condition: sel\n"
	rules, errs := Parse(src)
	if len(rules) != 1 || len(errs) != 1 {
		t.Fatalf("%d rules %v", len(rules), errs)
	}
	if errs[0].Doc != 2 || errs[0].Line != 16 || errs[0].Title != "broken" {
		t.Errorf("error: %+v", errs[0])
	}
}

func TestDocumentedMappingCoversCategories(t *testing.T) {
	for _, d := range Categories {
		c, ok := categories[d.Category]
		if !ok || c.kind != d.Kind || len(c.fields) != len(d.Fields) {
			t.Errorf("Categories[%s] disagrees with the evaluator", d.Category)
		}
	}
	services := 0
	for _, d := range Services {
		if d.Category {
			services++
			if c := categories[d.Name]; c.kind != KindLog || !slices.Equal(c.ops, d.Channels) || !slices.Equal(c.ids, d.EventIDs) {
				t.Errorf("Services[%s] disagrees with the evaluator", d.Name)
			}
		}
	}
	if len(Categories)+services != len(categories)-1 { // "dns" is an alias of dns_query
		t.Errorf("%d documented, %d supported", len(Categories)+services, len(categories))
	}
}

func FuzzParse(f *testing.F) {
	f.Add(testRule)
	f.Add(countRule)
	f.Add(correlationRules)
	f.Add(temporalRules)
	f.Add(sprayRule)
	f.Add(nestedRules)
	f.Fuzz(func(t *testing.T, src string) {
		rules, _ := Parse(src)
		for _, r := range rules {
			ev := proc(map[string]string{"CommandLine": "x", "Image": "/bin/sh"})
			if r.Match(ev) && r.Count != nil {
				c := NewCounter()
				c.SetRules(map[string]*Rule{"r": r})
				c.Add("r", "a", ev, time.Unix(1, 0), 1)
			}
			// What is stored is compiled again when the server starts.
			if again, errs := Parse(r.Source); len(errs) > 0 || len(again) == 0 {
				t.Fatalf("the source of a rule does not compile: %v\n%s", errs, r.Source)
			}
		}
	})
}
