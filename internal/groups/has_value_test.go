package groups

import "testing"

// "Is set" was about the sensor and not the field: an application without a
// publisher counted as having one as soon as anything was installed.
func TestHasAValueIsAboutTheField(t *testing.T) {
	d := Device{Sensors: map[string][]map[string]any{
		"installed_apps": {{"name": "git", "publisher": ""}, {"name": "vim", "publisher": nil}, {"name": "curl"}},
		"services":       {},
		"hardware":       {{"serial": "X1", "count_of": float64(0), "tpm": false, "groups": []any{}}},
		"custom_x":       {{"a": nil, "b": "v"}},
	}}
	for _, c := range []struct {
		field    string
		is, isnt bool
	}{
		{"installed_apps.name", true, false},
		{"installed_apps.publisher", false, true},
		{"services.name", false, true},
		{"hardware.serial", true, false},
		{"hardware.count_of", true, false},
		{"hardware.tpm", true, false},
		{"hardware.groups", false, true},
		{"custom_x.a", false, true},
		{"custom_x.b", true, false},
		// Never reported: neither.
		{"disks.mount", false, false},
	} {
		if got := Matches(d, []Rule{{c.field, OpExists, ""}}, true); got != c.is {
			t.Errorf("%s has a value = %v", c.field, got)
		}
		if got := Matches(d, []Rule{{c.field, OpNotExists, ""}}, true); got != c.isnt {
			t.Errorf("%s has no value = %v", c.field, got)
		}
	}
}
