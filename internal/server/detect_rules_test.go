package server

import (
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/store"
)

func TestDetectRuleKind(t *testing.T) {
	cases := map[string]string{
		"rule a { condition: true }":                         store.RuleKindYARA,
		"// header\nprivate rule a { condition: true }":      store.RuleKindYARA,
		"import \"pe\"\nrule a { condition: true }":          store.RuleKindYARA,
		"title: x\nlogsource:\n  category: process_creation": store.RuleKindSigma,
		"just some text": "",
	}
	for text, want := range cases {
		if got := detectRuleKind(text); got != want {
			t.Errorf("%q: got %q want %q", text, got, want)
		}
	}
}

func TestParseDetectionRulesMetadata(t *testing.T) {
	yaraText := parseDetectionRules("", `
rule one : malware test { meta: severity = "high" description = "first" strings: $a = "x" condition: $a }
rule two { meta: severity = "low" condition: filesize > 10 }
rule three { condition: true }
rule broken { condition: pe.is_dll() }`)
	kind, rules, errs := yaraText.kind, yaraText.rules, yaraText.errs
	if kind != store.RuleKindYARA || len(rules) != 3 || len(errs) != 1 {
		t.Fatalf("kind %q, %d rules, errors %+v", kind, len(rules), errs)
	}
	if rules[0].Severity != "critical" || rules[0].Description != "first" || strings.Join(rules[0].Tags, ",") != "malware,test" {
		t.Errorf("one: %+v", rules[0])
	}
	if rules[1].Severity != "info" || rules[2].Severity != "" {
		t.Errorf("severities: %q %q", rules[1].Severity, rules[2].Severity)
	}
	if errs[0].Rule != "broken" || errs[0].Line != 5 || errs[0].Column == 0 {
		t.Errorf("error: %+v", errs[0])
	}

	sigmaText := parseDetectionRules("", "title: t\nlevel: medium\nlogsource:\n  category: process_creation\ndetection:\n  s:\n    Image|endswith: /sh\n  condition: s\n")
	kind, rules, errs = sigmaText.kind, sigmaText.rules, sigmaText.errs
	if kind != store.RuleKindSigma || len(errs) != 0 || len(rules) != 1 || rules[0].Severity != "warning" || rules[0].Logsource != "process_creation" {
		t.Fatalf("sigma: %q %+v %+v", kind, rules, errs)
	}
	if errs := parseDetectionRules("", "neither").errs; len(errs) != 1 || !strings.Contains(errs[0].Message, "choose the kind") {
		t.Errorf("unknown kind: %+v", errs)
	}
	if errs := parseDetectionRules(store.RuleKindYARA, "// nothing").errs; len(errs) != 1 {
		t.Errorf("empty yara: %+v", errs)
	}
}

func TestSigmaEventMapping(t *testing.T) {
	ev := processSigmaEvent(proto.ProcessEvent{PID: 42, PPID: 1, Name: "curl", Exe: "/usr/bin/curl", Cmdline: "curl x",
		ParentName: "bash", Username: "root", Cwd: "/tmp"})
	want := map[string]string{"Image": "/usr/bin/curl", "ParentImage": "bash", "CommandLine": "curl x", "User": "root",
		"ProcessId": "42", "ParentProcessId": "1", "CurrentDirectory": "/tmp"}
	for k, v := range want {
		if ev.Fields[k] != v {
			t.Errorf("%s = %q want %q", k, ev.Fields[k], v)
		}
	}
	// An older agent sends no exe: Image falls back to the name.
	if ev := processSigmaEvent(proto.ProcessEvent{Name: "sh"}); ev.Fields["Image"] != "sh" || ev.Fields["ParentProcessId"] != "" {
		t.Errorf("fallback: %+v", ev.Fields)
	}
	reg, ok := recorderSigmaEvent("registry", recorderFields(proto.RecorderEvent{Kind: "registry", Op: "delete", Key: `HKLM\Run`, ValueName: "x"}))
	if !ok || reg.Fields["TargetObject"] != `HKLM\Run\x` || reg.Fields["EventType"] != "DeleteValue" || reg.Op != "delete" {
		t.Errorf("registry: %+v", reg)
	}
	net, _ := recorderSigmaEvent("network", recorderFields(proto.RecorderEvent{Kind: "network", Op: "connect", RemoteIP: "203.0.113.5", RemotePort: 4444}))
	if net.Fields["Initiated"] != "true" || net.Fields["DestinationPort"] != "4444" || net.Fields["DestinationIp"] != "203.0.113.5" {
		t.Errorf("network: %+v", net.Fields)
	}
	if _, ok := recorderSigmaEvent("logon", map[string]string{}); ok {
		t.Error("logon has no Sigma category")
	}
	if fe := fileSigmaEvent(proto.FileEvent{Path: "/etc/x", Op: "write"}); fe.Fields["TargetFilename"] != "/etc/x" || fe.Op != "write" {
		t.Errorf("file: %+v", fe)
	}
}

func TestSeverityFrom(t *testing.T) {
	for in, want := range map[string]string{"HIGH": "critical", "critical": "critical", "medium": "warning", "informational": "info", "": "x", "weird": "x"} {
		if got := severityFrom(in, "x"); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

// A private rule is stored with the rules that use it, one that nothing
// uses is mentioned, and a stored rule can be edited as it is stored.
func TestPrivateAndDependentRules(t *testing.T) {
	const text = `private rule helper { strings: $a = "x" condition: $a }
private rule spare { condition: true }
rule main { condition: helper and filesize < 10 }
rule plain { condition: true }`
	p := parseDetectionRules("", text)
	if len(p.errs) != 0 || len(p.rules) != 2 || len(p.notes) != 1 || !strings.Contains(p.notes[0], "spare") {
		t.Fatalf("%+v", p)
	}
	main := p.rules[0]
	if main.Name != "main" || !strings.Contains(main.Source, "helper") || strings.Contains(main.Source, "plain") || p.rules[1].Source != "rule plain { condition: true }" {
		t.Errorf("sources: %q, %q", main.Source, p.rules[1].Source)
	}
	if got, errs := parseOneRule("yara", "main", main.Source); len(errs) != 0 || got.Name != "main" || got.Source != main.Source {
		t.Errorf("saving it unchanged: %+v %+v", got, errs)
	}
	if got, errs := parseOneRule("yara", "main", strings.ReplaceAll(main.Source, "main", "renamed")); len(errs) != 0 || got.Name != "renamed" {
		t.Errorf("renaming it: %+v %+v", got, errs)
	}
	if _, errs := parseOneRule("yara", "main", text); len(errs) != 1 {
		t.Errorf("a source with other rules in it: %+v", errs)
	}
	if p := parseDetectionRules("yara", "private rule a { condition: true }"); len(p.errs) != 1 || !strings.Contains(p.errs[0].Message, "private") {
		t.Errorf("only private rules: %+v", p.errs)
	}
}
