package server

import (
	"slices"
	"testing"
)

// A rule the file wraps over two lines ended the list there, so the check
// passed on the rules before it alone. The same content, spelled the ways
// YAML allows.
func TestSCARulesAreReadWholeHoweverTheyAreWritten(t *testing.T) {
	want := []string{"f:/etc/a -> r:^one$", "c:sshd -T -> r:^x && r:y", "not f:/etc/it's"}
	for name, file := range map[string]string{
		"one line each": `
checks:
  - id: 1
    title: "a # b"
    condition: any
    rules:
      - 'f:/etc/a -> r:^one$'
      - "c:sshd -T -> r:^x && r:y"
      - 'not f:/etc/it''s'
  - id: 2
    rules:
      - 'f:/etc/b'
`,
		"wrapped": `
checks:
  - id: 1
    title: "a # b"
    condition: any
    rules:
      - 'f:/etc/a
        -> r:^one$'
      - "c:sshd -T ->
         r:^x
         && r:y"
      - not
        f:/etc/it's
  - id: 2
    rules:
      - 'f:/etc/b'
`,
		"at the key's indent": `
checks:
- id: 1
  title: "a # b"
  condition: any
  rules:
  - 'f:/etc/a -> r:^one$'
  - "c:sshd -T -> r:^x && r:y"
  - not f:/etc/it's
- id: 2
  rules:
  - 'f:/etc/b'
`,
		"with comments": `
checks:
  - id: 1 # the first
    title: "a # b" # its name
    condition: any # not all
    rules: # three
      - 'f:/etc/a -> r:^one$' # first
      # between
      - "c:sshd -T -> r:^x && r:y"	# second
      - not f:/etc/it's # third
  - id: 2
    rules:
      - 'f:/etc/b'
`,
	} {
		checks, err := parseSCAPolicy([]byte(file))
		if err != nil || len(checks) != 2 {
			t.Errorf("%s: %d checks, %v", name, len(checks), err)
			continue
		}
		c := checks[0]
		if c.ID != "1" || c.Title != "a # b" || c.Condition != "any" || !slices.Equal(c.Rules, want) {
			t.Errorf("%s: %+v, want the rules %q", name, c, want)
		}
		if !slices.Equal(checks[1].Rules, []string{"f:/etc/b"}) {
			t.Errorf("%s: the second check has %q", name, checks[1].Rules)
		}
	}
	// A # inside a value is not a comment.
	for in, want := range map[string]string{`'r:a # b'`: "r:a # b", `"a \" # b"`: `a " # b`, `a#b`: "a#b", `'it''s' # c`: "it's", `r:^#`: "r:^#"} {
		if got := unquote(in); got != want {
			t.Errorf("unquote(%s) is %q, want %q", in, got, want)
		}
	}
}
