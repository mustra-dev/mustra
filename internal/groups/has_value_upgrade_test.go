package groups

import "testing"

// Each rule as saved, and whether it matched before 1.53.0 an endpoint whose
// sensor never reported, reported nothing, has records without the field, and
// has records with it.
func TestUpgradeKeepsGroupMembers(t *testing.T) {
	for _, sensor := range []string{"installed_apps", "custom_csn-1"} {
		custom := sensor != "installed_apps"
		field := sensor + ".publisher"
		devices := []Device{
			{},
			{Sensors: map[string][]map[string]any{sensor: {}}},
			{Sensors: map[string][]map[string]any{sensor: {{"name": "a"}}}},
			{Sensors: map[string][]map[string]any{sensor: {{"name": "a", "publisher": "p"}}}},
		}
		for _, c := range []struct {
			name string
			rule Rule
			want [4]bool
		}{
			{"not_exists", Rule{Field: field, Op: OpNotExists}, [4]bool{false, true, false, false}},
			{"exists", Rule{Field: field, Op: OpExists}, [4]bool{false, false, !custom, true}},
			{"same row, not_exists", Rule{Field: sensor + "._row", Op: "same_row",
				Value: `[{"field":"` + sensor + `.name","op":"equals","value":"a"},{"field":"` + field + `","op":"not_exists","value":""}]`}, [4]bool{}},
			{"same row, exists", Rule{Field: sensor + "._row", Op: "same_row",
				Value: `[{"field":"` + sensor + `.name","op":"equals","value":"a"},{"field":"` + field + `","op":"exists","value":""}]`}, [4]bool{false, false, !custom, true}},
			{"same row, only exists", Rule{Field: sensor + "._row", Op: "same_row",
				Value: `[{"field":"` + field + `","op":"exists","value":""}]`}, [4]bool{false, false, !custom, true}},
			{"equals", Rule{Field: field, Op: OpEquals, Value: "p"}, [4]bool{false, false, false, true}},
		} {
			rules, _ := KeepMembers([]Rule{c.rule})
			if err := rules[0].Validate(); err != nil {
				t.Errorf("%s, %s: the rewritten rule cannot be saved: %v", sensor, c.name, err)
			}
			for i, d := range devices {
				if got := Matches(d, rules, true); got != c.want[i] {
					t.Errorf("%s, %s, endpoint %d: matches %v, was %v (now %+v)", sensor, c.name, i, got, c.want[i], rules[0])
				}
			}
			if again, changed := KeepMembers(rules); changed {
				t.Errorf("%s, %s: rewritten twice: %+v", sensor, c.name, again)
			}
		}
	}
	for _, r := range []Rule{{Field: "os", Op: OpExists}, {Field: "attr.owner", Op: OpNotExists}, {Field: "patches._status", Op: OpExists}} {
		if got, changed := KeepMembers([]Rule{r}); changed {
			t.Errorf("%+v became %+v", r, got)
		}
	}
}
