package scim

import (
	"encoding/json"
	"regexp"
	"strings"
)

var eqFilterRE = regexp.MustCompile(`(?i)^\s*(\w+)\s+eq\s+("(?:[^"\\]|\\.)*")\s*$`)

// parseEqFilter recognizes the one SCIM filter shape IdP provisioning
// clients actually send when checking whether a resource already exists:
// `attr eq "value"`, for the attributes in known. The attribute comes back
// as known spells it, because attribute names have no letter case in SCIM
// (RFC 7643, 2.1). Anything more elaborate (and/or, other operators, nested
// attribute paths) is not supported; see docs/ROADMAP.md.
//
// An empty filter is ok and names no attribute. A filter this does not know
// is not ok and must be refused: answered with everybody, it tells an IdP
// that the account it asks for is the first one on the list.
func parseEqFilter(filter string, known ...string) (attr, value string, ok bool) {
	if strings.TrimSpace(filter) == "" {
		return "", "", true
	}
	m := eqFilterRE.FindStringSubmatch(filter)
	if m == nil || json.Unmarshal([]byte(m[2]), &value) != nil {
		return "", "", false
	}
	for _, k := range known {
		if strings.EqualFold(k, m[1]) {
			return k, value, true
		}
	}
	return "", "", false
}

var memberFilterRE = regexp.MustCompile(`(?i)^\s*id\s+eq\s+("(?:[^"\\]|\\.)*")\s+and\s+members(?:\.value)?\s+eq\s+("(?:[^"\\]|\\.)*")\s*$`)

// parseMemberFilter recognizes how Entra ID asks whether somebody is in a
// group: `id eq "<group>" and members eq "<user>"`.
func parseMemberFilter(filter string) (group, member string, ok bool) {
	m := memberFilterRE.FindStringSubmatch(filter)
	if m == nil || json.Unmarshal([]byte(m[1]), &group) != nil || json.Unmarshal([]byte(m[2]), &member) != nil {
		return "", "", false
	}
	return group, member, true
}
