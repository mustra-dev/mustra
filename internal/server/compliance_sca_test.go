package server

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

// A fragment in the exact shape Wazuh publishes, including the details
// that trip a naive line parser: numeric ids, quoted values, a rule
// containing a colon and an arrow, and a `not` prefix.
const scaSample = `
policy:
  id: "cis_debian12"
  name: "CIS Debian 12 Benchmark"

requirements:
  name: "Debian check"
  rules:
    - 'f:/etc/debian_version'

checks:
  - id: 28500
    name: "Ensure cramfs kernel module is not available"
    description: "The cramfs filesystem type is a compressed read-only system."
    rationale: "Removing support reduces the attack surface."
    remediation: "Add install cramfs /bin/false to a modprobe config."
    condition: all
    compliance:
      - cis: ["1.1.1.1"]
    rules:
      - 'c:modprobe -n -v cramfs -> r:install /bin/true|install /bin/false'
      - 'not c:lsmod -> r:cramfs'

  - id: 28501
    name: "Ensure /tmp is a separate partition"
    condition: any
    rules:
      - 'c:findmnt --kernel /tmp -> r:\s/tmp\s'

  # A check with no rules can never produce a result and is dropped.
  - id: 28502
    name: "Documentation only"
`

func TestParseSCAPolicy(t *testing.T) {
	checks, err := parseSCAPolicy([]byte(scaSample))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	// The requirements block also has a `rules:` key — it must not be
	// mistaken for a check, and the ruleless check must be dropped.
	if len(checks) != 2 {
		t.Fatalf("want 2 checks, got %d: %+v", len(checks), checks)
	}

	first := checks[0]
	if first.ID != "28500" {
		t.Errorf("id: got %q, want 28500", first.ID)
	}
	if first.Title != "Ensure cramfs kernel module is not available" {
		t.Errorf("title: got %q", first.Title)
	}
	if first.Condition != "all" {
		t.Errorf("condition: got %q", first.Condition)
	}
	if len(first.Rules) != 2 {
		t.Fatalf("want 2 rules, got %d: %v", len(first.Rules), first.Rules)
	}
	// The arrow and the alternation inside the regex must survive intact —
	// mangling either silently changes what the check tests.
	if first.Rules[0] != `c:modprobe -n -v cramfs -> r:install /bin/true|install /bin/false` {
		t.Errorf("rule 0 was altered: %q", first.Rules[0])
	}
	if first.Rules[1] != "not c:lsmod -> r:cramfs" {
		t.Errorf("rule 1 was altered: %q", first.Rules[1])
	}
	if first.Remediation == "" {
		t.Error("remediation was dropped")
	}

	if checks[1].ID != "28501" || checks[1].Condition != "any" {
		t.Errorf("second check: %+v", checks[1])
	}
}

func TestParseSCARejectsNonPolicy(t *testing.T) {
	if _, err := parseSCAPolicy([]byte("just: some\nrandom: yaml\n")); err == nil {
		t.Error("a file with no checks should be rejected, not silently accepted as empty")
	}
}

// The `compliance:` block becomes the check's control mappings, in the map
// form current Wazuh content uses, the list form older files use, and with
// block lists; it does not swallow the rules that follow it.
func TestParseSCAControls(t *testing.T) {
	policy := `
policy:
  id: "x"
checks:
  - id: 35500
    name: "Ensure /tmp is a separate partition."
    compliance:
      cmmc: ["CM.L2-3.4.7", "SC.L2-3.13.6"]
      nist_800_171: ["3.4.7", "3.13.6"]
      nist_800_53: ["CM-6", 'CM-7']
    condition: all
    rules:
      - 'c:findmnt -kn /tmp -> r:\s*/tmp\s'
  - id: 35501
    title: "Older file"
    compliance:
      - cis: ["1.1.2"]
      - nist_sp_800-53: ["AC-6"]
      - pci_dss:
          - "2.2.4"
          - "2.2.5"
    rules:
      - 'f:/etc/fstab -> r:/tmp'
  - id: 35502
    title: "No mappings"
    rules:
      - 'f:/etc/passwd'
`
	checks, err := parseSCAPolicy([]byte(policy))
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 3 {
		t.Fatalf("got %d checks", len(checks))
	}
	want := []map[string][]string{
		{"cmmc": {"CM.L2-3.4.7", "SC.L2-3.13.6"}, "nist_800_171": {"3.4.7", "3.13.6"}, "nist_800_53": {"CM-6", "CM-7"}},
		{"cis": {"1.1.2"}, "nist_800_53": {"AC-6"}, "pci_dss": {"2.2.4", "2.2.5"}},
		nil,
	}
	for i, c := range checks {
		if !reflect.DeepEqual(c.Controls, want[i]) {
			t.Errorf("check %s: controls %v, want %v", c.ID, c.Controls, want[i])
		}
		if len(c.Rules) != 1 {
			t.Errorf("check %s: rules %v", c.ID, c.Rules)
		}
	}
	if checks[0].Condition != "all" {
		t.Errorf("condition after the compliance block was lost: %q", checks[0].Condition)
	}
}

// A quoted YAML scalar is written escaped: a quote doubled inside single
// quotes, a backslash doubled inside double quotes. Read literally, both
// change the rule: the first two lines below are from the published Ubuntu
// 24.04 policy, and the second passed on endpoints that had Apport enabled.
func TestParseSCAUnescapesQuotedRules(t *testing.T) {
	checks, err := parseSCAPolicy([]byte(`checks:
  - id: 1
    name: 'Ensure root''s "umask" is set'
    condition: any
    rules:
      - 'c:awk -F: ''($2 == "") {print $1}'' /etc/shadow -> r:\w+'
      - "not f:/etc/default/apport -> n:enabled=(\\d+) compare != 0"
      - "f:/etc/x -> r:\"a\\\\b\""
      - "f:/etc/x -> r:^\s*a\d$"
      - f:/etc/x -> r:a\\b''c
      - 'r:it''s'
`))
	if err != nil {
		t.Fatal(err)
	}
	if want := `Ensure root's "umask" is set`; checks[0].Title != want {
		t.Errorf("title = %q, want %q", checks[0].Title, want)
	}
	want := []string{
		`c:awk -F: '($2 == "") {print $1}' /etc/shadow -> r:\w+`,
		`not f:/etc/default/apport -> n:enabled=(\d+) compare != 0`,
		`f:/etc/x -> r:"a\\b"`,
		// Not a YAML escape: a hand-written pattern, kept as it stands.
		`f:/etc/x -> r:^\s*a\d$`,
		// Unquoted scalars have no escapes.
		`f:/etc/x -> r:a\\b''c`,
		`r:it's`,
	}
	if !slices.Equal(checks[0].Rules, want) {
		t.Errorf("rules:\n%s\nwant:\n%s", strings.Join(checks[0].Rules, "\n"), strings.Join(want, "\n"))
	}
}

func FuzzParseSCAPolicy(f *testing.F) {
	f.Add("checks:\n  - id: 1\n    name: 'a''b'\n    rules:\n      - \"c:x -> r:\\\\d\"\n")
	f.Add("checks:\n  - id: \"\\\n    rules:\n      - '\n      - \"\\\"\n")
	f.Add("checks:\n - id: 1\n   compliance:\n    - \"\n    - a: [\"\\\"]\n   rules:\n    - a\n")
	f.Add("checks:\n  - title: >\n      a\n\n        b\n    remediation: |-\n      rules:\n    rules:\n      - 'f:/x'\n")
	f.Add("variables:\n  $a: /b,/c\nchecks:\n- id: 1\n  rules:\n    - 'f:$a$a -> r:$'\n")
	f.Fuzz(func(t *testing.T, data string) {
		checks, err := parseSCAPolicy([]byte(data))
		if err == nil && len(checks) == 0 {
			t.Fatal("no checks and no error")
		}
		size := 0
		for _, c := range checks {
			if len(c.Rules) == 0 {
				t.Fatal("a check without rules was kept")
			}
			for _, rule := range c.Rules {
				size += len(rule)
			}
		}
		if size > len(data)+scaVariablesMax {
			t.Fatalf("%d bytes became %d", len(data), size)
		}
	})
}

// Most published policies name their files once, in a `variables:` block. Read
// as written, "f:$sshd_file" is a file that never exists: the check always
// failed, and one that starts with "not" always passed.
func TestSCAVariables(t *testing.T) {
	checks, err := parseSCAPolicy([]byte(`policy:
  id: "web"
requirements:
  rules:
    - 'f:$conf'

variables:
  $sshd_file: /etc/ssh/sshd_config
  $conf: /etc/httpd/httpd.conf
  # $conf: /etc/apache2/apache2.conf
  $conf-dirs: "/etc/httpd/conf.d,/etc/httpd/modsecurity.d"
  $php.ini: /etc/php.ini
  $enabled-modules: httpd -M
  not_a_variable: x
  $empty:

checks:
  - id: 1
    title: "Paths"
    rules:
      - 'f:$sshd_file -> r:^\s*PermitRootLogin\s*no$'
      - "not d:$conf-dirs -> r:conf -> r:AllowOverrideList"
      - 'f:$conf'
      - 'f:$php.ini -> r:$conf'
      - 'c:$enabled-modules -> r:dav_'
      - 'c:sh -c "echo $HOME $empty" -> r:x'
      - 'f:/etc/shadow -> !r:^\w+:\$6\$'
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		`f:/etc/ssh/sshd_config -> r:^\s*PermitRootLogin\s*no$`,
		`not d:/etc/httpd/conf.d,/etc/httpd/modsecurity.d -> r:conf -> r:AllowOverrideList`,
		`f:/etc/httpd/httpd.conf`,
		`f:/etc/php.ini -> r:$conf`,
		`c:httpd -M -> r:dav_`,
		`c:sh -c "echo $HOME $empty" -> r:x`,
		`f:/etc/shadow -> !r:^\w+:\$6\$`,
	}
	if len(checks) != 1 || !slices.Equal(checks[0].Rules, want) {
		t.Fatalf("got  %q\nwant %q", checks, want)
	}
}

// Variables may not turn a small file into a huge one.
func TestSCAVariablesAreBounded(t *testing.T) {
	policy := "variables:\n  $a: /" + strings.Repeat("a", 1<<20) + "\nchecks:\n  - id: 1\n    rules:\n      - 'f:" +
		strings.Repeat("$a", 1<<20) + "'\n"
	if _, err := parseSCAPolicy([]byte(policy)); err == nil {
		t.Fatal("a policy that grows a million times was accepted")
	}
}

// Some published policies write their texts below the key. Only the ">" was
// read: no reason, and a fix of ">" copied into Enforce.
func TestSCATextBelowItsKey(t *testing.T) {
	checks, err := parseSCAPolicy([]byte(`checks:
  - title: >
      Ensure squashfs is
      disabled
    id: 21000
    description: >
      A compressed filesystem.
    impact: |
      id: 9
      rules:
        - 'f:/not/a/rule'
    remediation: >
      Edit a file
      in /etc/modprobe.d.

      Run:
        modprobe -r squashfs
    condition: any
    rules:
      - "c:modprobe -n -v squashfs -> r:install"
  - id: 21001
    title: "Next"
    remediation: |-
      one
      two

      three
    rules:
      - 'f:/x'
`))
	if err != nil || len(checks) != 2 {
		t.Fatalf("%d checks, %v", len(checks), err)
	}
	c := checks[0]
	if c.ID != "21000" || c.Title != "Ensure squashfs is disabled" || c.Rationale != "A compressed filesystem." || c.Condition != "any" ||
		c.Remediation != "Edit a file in /etc/modprobe.d.\nRun:\n  modprobe -r squashfs" ||
		!slices.Equal(c.Rules, []string{"c:modprobe -n -v squashfs -> r:install"}) {
		t.Errorf("first check: %q", c)
	}
	if c := checks[1]; c.Title != "Next" || c.Remediation != "one\ntwo\n\nthree" || len(c.Rules) != 1 {
		t.Errorf("second check: %q", c)
	}
}

// Results are stored by check ID. A policy put together from two files can
// have one twice, and then no result of any scan with it could be stored.
func TestSCARepeatedIDs(t *testing.T) {
	checks, err := parseSCAPolicy([]byte(`checks:
  - id: 1
    title: "One"
    rules: 
      - 'f:/a'
  - id: 1-2
    title: "Taken"
    rules:
      - 'f:/b'
  - id: 1
    title: "Another"
    rules:
      - 'f:/c'
  - rules:
      - 'f:/d'
  - rules:
      - 'f:/e'
`))
	if err != nil || len(checks) != 5 {
		t.Fatalf("%d checks, %v", len(checks), err)
	}
	seen := map[string]bool{}
	for _, c := range checks {
		if seen[c.ID] {
			t.Errorf("%q is there twice", c.ID)
		}
		seen[c.ID] = true
	}
	if checks[0].ID != "1" || checks[1].ID != "1-2" {
		t.Errorf("the first check of an ID was renamed: %q, %q", checks[0].ID, checks[1].ID)
	}

	f, policy, checksOf := complianceFixture(t)
	p := policy("Twice " + f.host)
	var rows []store.ComplianceResult
	for _, c := range checks {
		rows = append(rows, store.ComplianceResult{AgentID: f.agent, PolicyID: p.ID, CheckID: c.ID, Title: c.Title, State: "pass"})
	}
	if err := f.st.ReplaceComplianceResults(f.ctx, f.agent, p.ID, rows); err != nil || checksOf(p.ID) != 5 {
		t.Errorf("%d results stored, %v", checksOf(p.ID), err)
	}
}
