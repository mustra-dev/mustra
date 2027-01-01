package groups

import (
	"encoding/json"
	"strings"
)

// KeepMembers rewrites rules saved before 1.53.0, when "has a value" and "has
// no value" asked whether the sensor had any record and not about the field
// named. Policies and schedules act on a group's members, so an upgrade must
// not add endpoints to it: the rewritten rules match exactly those the old
// ones did. It reports whether anything had to change.
func KeepMembers(rules []Rule) ([]Rule, bool) {
	out, changed := make([]Rule, 0, len(rules)), false
	for _, r := range rules {
		kept := keepMembers(r)
		changed = changed || kept != r
		out = append(out, kept)
	}
	return out, changed
}

func keepMembers(r Rule) Rule {
	sensor, key, ok := strings.Cut(r.Field, ".")
	if !ok || sensor == "attr" {
		return r
	}
	some := Rule{Field: sensor + ".count", Op: OpGT, Value: "0"}
	custom := strings.HasPrefix(sensor, "custom_")
	if r.Op == "same_row" {
		var children, rest []Rule
		if json.Unmarshal([]byte(r.Value), &children) != nil {
			return r
		}
		for _, c := range children {
			switch {
			case c.Op == OpNotExists:
				// Of one record this was never true.
				return Rule{Field: sensor + ".count", Op: OpLT, Value: "0"}
			case c.Op == OpExists && !custom:
				// And this always.
			default:
				rest = append(rest, c)
			}
		}
		if len(rest) == len(children) {
			return r
		}
		if len(rest) == 0 {
			return some
		}
		raw, err := json.Marshal(rest)
		if err != nil {
			return r
		}
		r.Value = string(raw)
		return r
	}
	if key == "count" || strings.HasPrefix(key, "_") {
		return r
	}
	switch {
	case r.Op == OpNotExists:
		return Rule{Field: sensor + ".count", Op: OpEquals, Value: "0"}
	case r.Op == OpExists && !custom:
		return some
	}
	return r
}
