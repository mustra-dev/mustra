package server

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/mustra-dev/mustra/internal/proto"
)

// A parser for the subset of YAML that Wazuh SCA policies actually use.
//
// Written rather than pulled in as a dependency, deliberately. SCA files
// are a narrow, regular shape — a `checks:` list of maps with scalar
// fields and two string lists — and a general YAML library would be a new
// dependency, a new parser to keep current, and a much larger surface than
// this needs. If policies ever outgrow this shape, swapping in a real YAML
// package is a contained change behind this one function.
//
// What it handles:
//
//	variables:
//	  $sshd_file: /etc/ssh/sshd_config
//	checks:
//	  - id: 28500
//	    title: "Ensure cramfs is not available"
//	    rationale: "..."
//	    remediation: "..."
//	    condition: all
//	    rules:
//	      - 'c:modprobe -n -v cramfs -> r:install /bin/true'
//	      - 'not c:lsmod -> r:cramfs'
//
// Anything it cannot make sense of is skipped rather than guessed at, and
// the count of what was skipped is worth surfacing so a half-read policy
// doesn't pass for a complete one.
func parseSCAPolicy(data []byte) ([]proto.ComplianceCheck, error) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	vars := scaVariables(lines)

	inChecks := false
	var checks []proto.ComplianceCheck
	var cur *proto.ComplianceCheck
	var inRules bool
	// The check's `compliance:` block: framework → control IDs, written
	// either as a map (`nist_800_53: ["CM-2"]`, current Wazuh content) or
	// as a list of one-key maps (`- nist_sp_800-53: ["CM-2"]`, older
	// files), each value a flow list or an indented block list.
	inCompliance := false
	complianceIndent, lastFramework := -1, ""
	rulesIndent := -1
	// The indent of the checks list itself. Without tracking it, any
	// nested list — SCA files all carry a `compliance:` block of them —
	// looks like the start of a new check, and every check after the first
	// gets merged into one with all their rules pooled together.
	itemIndent := -1

	flush := func() {
		if cur != nil && len(cur.Controls) == 0 {
			cur.Controls = nil
		}
		inCompliance = false
		// A check with no rules can never produce a result, so keeping it
		// would only inflate the count with entries that always answer
		// "unknown".
		if cur != nil && len(cur.Rules) > 0 {
			for i, rule := range cur.Rules {
				cur.Rules[i] = unquote(rule)
			}
			if cur.ID == "" {
				cur.ID = slugify(cur.Title)
			}
			checks = append(checks, *cur)
		}
		cur = nil
		inRules = false
		rulesIndent = -1
	}

	// A value written as indented text under its key ("remediation: >").
	var text *blockText

	for _, raw := range lines {
		line := strings.TrimRight(raw, " \t")
		if text != nil {
			if text.add(line) {
				continue
			}
			text.done()
			text = nil
		}
		if line == "" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		keyIndent := indent
		trimmed := strings.TrimSpace(line)

		if !inChecks {
			if uncomment(trimmed) == "checks:" {
				inChecks = true
			}
			continue
		}

		if inCompliance {
			if indent > complianceIndent || indent == complianceIndent && strings.HasPrefix(trimmed, "- ") && indent > itemIndent {
				item := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
				if k, v, ok := strings.Cut(item, ":"); ok && !strings.HasPrefix(item, "\"") {
					lastFramework = normalizeFramework(k)
					cur.Controls[lastFramework] = append(cur.Controls[lastFramework], flowList(v)...)
				} else if lastFramework != "" && strings.HasPrefix(trimmed, "- ") {
					cur.Controls[lastFramework] = append(cur.Controls[lastFramework], unquote(item))
				}
				continue
			}
			inCompliance = false
			if len(cur.Controls) == 0 {
				cur.Controls = nil
			}
		}

		// Inside a rules list, every item belongs to it until the indent
		// drops back to the check's own fields. Checked before the
		// new-check test, since a rule is also a list item.
		if inRules {
			last := len(cur.Rules) - 1
			if indent > rulesIndent && last >= 0 && (!strings.HasPrefix(trimmed, "- ") || openQuote(cur.Rules[last])) {
				cur.Rules[last] = foldLine(cur.Rules[last], trimmed)
				continue
			}
			if strings.HasPrefix(trimmed, "- ") && indent >= rulesIndent {
				// Unquoted once it is whole, in flush.
				cur.Rules = append(cur.Rules, strings.TrimSpace(strings.TrimPrefix(trimmed, "- ")))
				continue
			}
			inRules = false
		}

		// A list item at the checks list's own indent starts a new check.
		// Anything deeper is a nested list inside the current one — the
		// `compliance:` block, most often — and must not.
		if strings.HasPrefix(trimmed, "- ") {
			if itemIndent == -1 {
				itemIndent = indent
			}
			if indent > itemIndent {
				continue // nested list; nothing here is a check field
			}
			flush()
			cur = &proto.ComplianceCheck{}
			field := strings.TrimSpace(strings.TrimPrefix(trimmed, "- "))
			keyIndent += len(trimmed) - len(field)
			trimmed = field
			if trimmed == "" {
				continue
			}
		}
		if cur == nil {
			continue
		}
		// A field indented deeper than the check's own fields belongs to a
		// nested structure, not to the check.
		if itemIndent >= 0 && indent > itemIndent+4 {
			continue
		}

		key, value, ok := strings.Cut(trimmed, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if value = uncomment(value); blockMark.MatchString(value) {
			text = &blockText{keyIndent: keyIndent, folded: value[0] == '>', into: new(string)}
			switch key {
			case "name", "title":
				if cur.Title == "" {
					text.into = &cur.Title
				}
			case "rationale", "description":
				if cur.Rationale == "" {
					text.into = &cur.Rationale
				}
			case "remediation":
				text.into = &cur.Remediation
			}
			continue
		}
		value = unquote(value)

		switch key {
		case "id":
			cur.ID = value
		// Wazuh SCA uses `name` for the check's title. `title` is accepted
		// too because it is the obvious guess when hand-writing a policy —
		// and a fixture written against that guess is exactly how this was
		// missed until a real published file was parsed.
		case "name", "title":
			if cur.Title == "" {
				cur.Title = value
			}
		case "rationale", "description":
			if cur.Rationale == "" {
				cur.Rationale = value
			}
		case "remediation":
			cur.Remediation = value
		case "condition":
			cur.Condition = value
		case "rules":
			inRules = true
			rulesIndent = keyIndent // where YAML lets its items start
		case "compliance":
			inCompliance, complianceIndent, lastFramework = true, keyIndent, ""
			if cur.Controls == nil {
				cur.Controls = map[string][]string{}
			}
		}
	}
	if text != nil {
		text.done()
	}
	flush()

	if len(checks) == 0 {
		return nil, fmt.Errorf("no checks found — is this a Wazuh SCA policy file?")
	}
	uniqueIDs(checks)
	if err := vars.fill(checks); err != nil {
		return nil, err
	}
	return checks, nil
}

// uniqueIDs gives a check its own ID when an earlier one has the same:
// results are stored by it.
func uniqueIDs(checks []proto.ComplianceCheck) {
	taken := map[string]bool{}
	for _, c := range checks {
		taken[c.ID] = true
	}
	seen, last := map[string]bool{}, map[string]int{}
	for i := range checks {
		id := checks[i].ID
		if !seen[id] {
			seen[id] = true
			continue
		}
		n := max(last[id], 1) + 1
		for taken[id+"-"+strconv.Itoa(n)] {
			n++
		}
		last[id] = n
		checks[i].ID = id + "-" + strconv.Itoa(n)
		taken[checks[i].ID] = true
	}
}

// blockMark is what stands after a key whose value is the indented text below.
var blockMark = regexp.MustCompile(`^[|>][-+0-9]{0,2}$`)

// blockText collects such a value. Text under a key nobody reads is collected
// too, or a line of it that looks like a field would be taken for one.
type blockText struct {
	keyIndent, indent int
	folded, gap       bool
	text              strings.Builder
	into              *string
}

func (b *blockText) done() { *b.into = b.text.String() }

// add takes one line, or says that the text ended before it.
func (b *blockText) add(line string) bool {
	trimmed := strings.TrimLeft(line, " ")
	if trimmed == "" {
		b.gap = b.text.Len() > 0
		return true
	}
	indent := len(line) - len(trimmed)
	if indent <= b.keyIndent {
		return false
	}
	if b.text.Len() == 0 {
		b.indent = indent
		b.text.WriteString(trimmed)
		return true
	}
	// Folded text is one paragraph until an empty or a further indented line.
	join := "\n"
	switch {
	case b.gap && !b.folded:
		join = "\n\n"
	case b.folded && !b.gap && indent <= b.indent:
		join = " "
	}
	b.gap = false
	b.text.WriteString(join)
	b.text.WriteString(line[min(b.indent, indent):])
	return true
}

// scaVars is a policy's `variables:` block: names that begin with a $, and
// the path, list of paths or command each stands for.
type scaVars map[string]string

// scaVariablesMax bounds what variables may add to a policy, so that a small
// file cannot ask for a huge one.
const scaVariablesMax = 4 << 20

func scaVariables(lines []string) scaVars {
	vars := scaVars{}
	inside := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			inside = trimmed == "variables:"
			continue
		}
		if !inside {
			continue
		}
		name, value, ok := strings.Cut(trimmed, ":")
		name = unquote(name)
		if value = unquote(value); ok && len(name) > 1 && name[0] == '$' && value != "" {
			vars[name] = value
		}
	}
	return vars
}

// fill puts the values in the rules. Only what a rule looks at is filled in,
// as Wazuh does: in its pattern a $ is the end of the line.
func (vars scaVars) fill(checks []proto.ComplianceCheck) error {
	if len(vars) == 0 {
		return nil
	}
	// The longest name first, or $conf would be read inside $conf-dirs.
	names := slices.SortedFunc(maps.Keys(vars), func(a, b string) int {
		return cmp.Or(cmp.Compare(len(b), len(a)), strings.Compare(a, b))
	})
	pairs, longest := []string{}, 0
	for _, name := range names {
		pairs = append(pairs, name, vars[name])
		longest = max(longest, len(vars[name]))
	}
	replacer, room := strings.NewReplacer(pairs...), scaVariablesMax
	for _, c := range checks {
		for i, rule := range c.Rules {
			target, rest, hasRest := strings.Cut(rule, " -> ")
			uses := strings.Count(target, "$")
			if uses == 0 {
				continue
			}
			if longest > room/uses {
				return fmt.Errorf("the policy's variables make its rules too long")
			}
			filled := replacer.Replace(target)
			room -= max(0, len(filled)-len(target))
			if hasRest {
				filled += " -> " + rest
			}
			c.Rules[i] = filled
		}
	}
	return nil
}

// unquote reads a YAML scalar: quotes off, and that quote style's escapes
// undone. Published policies write their commands and patterns escaped, with
// quotes or backslashes doubled; left as written, the endpoint would run a
// different command or look for a different pattern.
func unquote(s string) string {
	s = uncomment(s)
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
	}
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return yamlEscapes.Replace(s[1 : len(s)-1])
	}
	// A bare numeric id parses fine as a string; this just normalizes it.
	if n, err := strconv.Atoi(s); err == nil {
		return strconv.Itoa(n)
	}
	return s
}

// quoteEnd is where the quoted value s begins with ends, or -1 when s is not
// quoted or the quote is still open.
func quoteEnd(s string) int {
	if s == "" || s[0] != '\'' && s[0] != '"' {
		return -1
	}
	for i := 1; i < len(s); i++ {
		switch {
		case s[0] == '"' && s[i] == '\\':
			i++
		case s[i] != s[0]:
		case s[0] == '\'' && i+1 < len(s) && s[i+1] == '\'':
			i++
		default:
			return i
		}
	}
	return -1
}

func openQuote(s string) bool {
	return s != "" && (s[0] == '\'' || s[0] == '"') && quoteEnd(s) < 0
}

// uncomment drops the comment after a value: a # with a space before it that
// is not inside quotes.
func uncomment(s string) string {
	s = strings.TrimSpace(s)
	if s != "" && (s[0] == '\'' || s[0] == '"') {
		if end := quoteEnd(s); end > 0 && strings.HasPrefix(strings.TrimSpace(s[end+1:]), "#") {
			return s[:end+1]
		}
		return s
	}
	for i := range len(s) {
		if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return s
}

// foldLine joins the next line of a value that goes on there, as YAML does:
// with a space, or with nothing where a double-quoted line ends in a
// backslash, whose next line may begin with one to keep its spaces.
func foldLine(value, next string) string {
	if before, ok := strings.CutSuffix(value, `\`); ok && value[0] == '"' {
		return before + strings.TrimPrefix(next, `\`)
	}
	return value + " " + next
}

// yamlEscapes covers the escapes SCA policies use. Any other backslash is
// kept: a hand-written "\s" is not valid YAML, and can only have been meant
// as the pattern.
var yamlEscapes = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\/`, `/`, `\t`, "\t", `\n`, "\n", `\r`, "\r")

// normalizeFramework gives one key per framework whichever way a file
// spells it: "nist_sp_800-53" and "nist_800_53" are the same catalogue.
func normalizeFramework(k string) string {
	k = strings.ToLower(strings.Trim(strings.TrimSpace(k), `"'`))
	k = strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(k)
	switch k {
	case "nist_sp_800_53", "nist_800_53r5", "nist_sp_800_53r5":
		return "nist_800_53"
	case "nist_sp_800_171", "nist_800_171r2", "nist_800_171r3":
		return "nist_800_171"
	}
	return k
}

// flowList reads a YAML flow sequence of scalars (`["CM-2", 'CM-6']`), or a
// single scalar; an empty value (a block list follows) gives nothing.
func flowList(v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	v = strings.TrimSuffix(strings.TrimPrefix(v, "["), "]")
	var out []string
	for _, part := range strings.Split(v, ",") {
		if id := unquote(part); id != "" {
			out = append(out, id)
		}
	}
	return out
}
