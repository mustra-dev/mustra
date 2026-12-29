package sigma

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const sprayRule = `title: One address fails to log on to many computers
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
    IpAddress|cidr: 10.0.0.0/8
  timeframe: 10m
  condition: selection | count(Computer) by IpAddress > 2
level: high
`

func logRule(source, detection string) string {
	return "title: t\nlogsource:\n  " + source + "\ndetection:\n  " + detection + "\n"
}

func TestLogRules(t *testing.T) {
	security := "product: windows\n  service: security"
	r := one(t, logRule(security, "sel:\n    EventID: [4720, 4726]\n    TargetUserName|endswith: '$'\n  condition: sel"))
	if r.Kind != KindLog || r.Logsource.String() != "windows/security" || !r.OnProduct("windows") || r.OnProduct("linux") {
		t.Fatalf("%+v", r)
	}
	if logs := r.Logs(); len(logs) != 1 || logs[0].Channel != "Security" || !slices.Equal(logs[0].IDs, []string{"4720", "4726"}) {
		t.Errorf("logs %+v", logs)
	}
	ev := Event{Kind: KindLog, Op: "Security", OS: "windows", Fields: map[string]string{"EventID": "4720", "TargetUserName": "evil$"}}
	if !r.Match(ev) {
		t.Error("no match")
	}
	ev.Op = "System"
	if r.Match(ev) {
		t.Error("matched an event of another channel")
	}

	ps := one(t, logRule("product: windows\n  category: ps_script", "sel:\n    ScriptBlockText|contains: 'mimikatz'\n  condition: sel"))
	ev = Event{Kind: KindLog, Op: "PowerShellCore/Operational", OS: "windows", Fields: map[string]string{"EventID": "4104", "ScriptBlockText": "Invoke-Mimikatz"}}
	if len(ps.Logs()) != 2 || !slices.Equal(ps.Logs()[1].IDs, []string{"4104"}) || !ps.Match(ev) {
		t.Errorf("ps_script: %+v", ps.Logs())
	}
	ev.Fields["EventID"] = "4103"
	if ps.Match(ev) {
		t.Error("a category matched an event that is not of it")
	}
	if !ps.Match(ps.Sample(map[string]string{"ScriptBlockText": "mimikatz"})) {
		t.Error("a sample without an EventID does not match")
	}

	au := one(t, logRule("service: auditd", "sel:\n    type: execve\n    a0: wget\n  condition: sel"))
	if logs := au.Logs(); logs[0].Channel != Auditd || !slices.Equal(logs[0].IDs, []string{"EXECVE"}) || au.Logsource.String() != "linux/auditd" {
		t.Errorf("auditd: %+v %s", logs, au.Logsource)
	}
}

// What a rule is said to need must cover all it can match.
func TestLogPins(t *testing.T) {
	const system = "product: windows\n  service: system"
	for _, c := range []struct {
		detection string
		want      string
	}{
		{"a: {EventID: 1}\n  b: {EventID: 2}\n  condition: a or b", "1 2"},
		{"a: {EventID: [1, 2]}\n  b: {EventID: [2, 3]}\n  condition: a and b", "2"},
		{"a: {EventID: 1}\n  b: {X: y}\n  condition: a and b", "1"},
		{"a: {EventID: 1}\n  b: {X: y}\n  condition: a or b", ""},
		{"a: {EventID: 1}\n  condition: not a", ""},
		{"a: {EventID: 1}\n  b: {EventID: 2}\n  condition: a and not b", "1"},
		{"a: {EventID: 1}\n  a2: {EventID: 2}\n  condition: 1 of a*", "1 2"},
		{"a: {EventID: 1}\n  a2: {X: y}\n  condition: 1 of a*", ""},
		{"a: {EventID: 1}\n  a2: {X: y}\n  condition: all of a*", "1"},
		{"a: [{EventID: 1}, {EventID: 3, X: y}]\n  condition: a", "1 3"},
		{"a: [{EventID: 1}, {X: y}]\n  condition: a", ""},
		{"a: [word]\n  condition: a", ""},
		{"a: {EventID: '1*'}\n  condition: a", ""},
		{"a: {EventID|contains: 1}\n  condition: a", ""},
		{"a: {EventID: [1, null]}\n  condition: a", ""},
		{"a: {EventID: 1}\n  b: {X: y}\n  condition: [a, b]", ""},
	} {
		r := one(t, logRule(system, c.detection))
		if got := strings.Join(r.Logs()[0].IDs, " "); got != c.want {
			t.Errorf("%s\n needs %q, want %q", c.detection, got, c.want)
		}
	}
	for _, c := range []struct{ source, detection, msg string }{
		{"product: windows\n  service: security", "a: {X: y}\n  condition: a", "too busy"},
		{"service: sysmon", "a: {EventID: 1}\n  condition: not a", "too busy"},
		{system, "a: {EventID: 1}\n  b: {EventID: 2}\n  condition: a and b", "no event can match"},
		{"category: ps_script", "a: {EventID: 1}\n  condition: a", "no event can match"},
		{"category: ps_script\n  service: powershell", "a: {X: y}\n  condition: a", "not both"},
		{"product: linux\n  service: security", "a: {EventID: 1}\n  condition: a", `service "security" of linux`},
		{"product: windows\n  service: sshd", "a: [x]\n  condition: a", `service "sshd" of windows`},
		{"service: sshd", "a:\n    '|all': []\n  condition: a", "needs a list"},
		{"service: sshd", "a:\n    '|all': x\n  condition: a", "needs a list"},
		{"service: sshd", "a:\n    '|all': [x]\n    b: c\n  condition: a", "alone"},
		{"service: sshd", "a:\n    '|re': [x]\n  condition: a", "alone"},
		{"product: macos\n  service: auditd", "a: {type: x}\n  condition: a", "of macos"},
	} {
		if _, errs := Parse(logRule(c.source, c.detection)); len(errs) != 1 || !strings.Contains(errs[0].Msg, c.msg) {
			t.Errorf("%s %s: %v, want %q", c.source, c.detection, errs, c.msg)
		}
	}
}

func TestCountEndpoints(t *testing.T) {
	r := one(t, sprayRule)
	if !r.Count.Endpoints || r.Count.String() != "at least 3 different endpoints within 10m with the same IpAddress" || slices.Contains(r.Fields, "Computer") {
		t.Fatalf("%+v %v %q", r.Count, r.Fields, r.Count)
	}
	c := NewCounter()
	base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return base }
	c.SetRules(map[string]*Rule{"r": r})
	see := func(endpoint, ip string, at time.Duration) *Hit {
		ev := Event{Kind: KindLog, Op: "Security", OS: "windows", Fields: map[string]string{"EventID": "4625", "IpAddress": ip}}
		if !r.Match(ev) {
			t.Fatal("no match")
		}
		return c.Add("r", endpoint, ev, base.Add(at), 5)
	}
	for i, e := range []string{"a", "a", "b", "a"} {
		if see(e, "10.0.0.9", time.Duration(i)*time.Second) != nil {
			t.Fatalf("two endpoints were enough")
		}
	}
	if see("c", "10.0.0.10", 5*time.Second) != nil {
		t.Fatal("another address counted along")
	}
	// What was counted is kept over a restart.
	saved, err := c.Save()
	if err != nil {
		t.Fatal(err)
	}
	c = NewCounter()
	c.now = func() time.Time { return base }
	c.SetRules(map[string]*Rule{"r": r})
	if err := c.Restore("r", saved["r"]); err != nil {
		t.Fatal(err)
	}
	h := see("d", "10.0.0.9", 6*time.Second)
	if h == nil || h.Count != 3 || !slices.Equal(h.Endpoints, []string{"b", "a", "d"}) {
		t.Fatalf("%+v", h)
	}
	if see("e", "10.0.0.9", 7*time.Second) != nil {
		t.Error("a reported endpoint was counted again")
	}

	cor := strings.Replace(correlationRules, "    - ComputerName\n", "", 1)
	cor = strings.Replace(cor, "field: DestinationIp", "field: Hostname", 1)
	if r := one(t, cor); !r.Count.Endpoints || r.Count.Field != "Hostname" {
		t.Errorf("%+v", r.Count)
	}
}

func TestLinuxLogs(t *testing.T) {
	r := one(t, logRule("product: linux\n  service: SSHD", "words:\n    '|all': [Failed, 'from 192.0.2.*']\n  other: [root, admin]\n  condition: words and other"))
	if logs := r.Logs(); len(logs) != 1 || logs[0].Channel != Sshd || logs[0].IDs != nil || !r.OnProduct("linux") || r.OnProduct("windows") {
		t.Fatalf("%+v", logs)
	}
	for msg, want := range map[string]bool{
		"Failed password for root from 192.0.2.7":    true,
		"failed password for admin from 192.0.2.7":   true,
		"Failed password for bob from 192.0.2.7":     false,
		"Failed password for root from 198.51.100.7": false,
		"Accepted password for root from 192.0.2.7":  false,
	} {
		if got := r.Match(Event{Kind: KindLog, Op: Sshd, OS: "linux", Fields: map[string]string{"message": msg, "program": "sshd"}}); got != want {
			t.Errorf("%s: %v", msg, got)
		}
	}
	if r.Match(Event{Kind: KindLog, Op: Auth, OS: "linux", Fields: map[string]string{"message": "Failed password for root from 192.0.2.7"}}) {
		t.Error("matched another log")
	}
}
