package groups

import (
	"slices"
	"testing"
)

// The last value of a list may end in a parenthesis of its own, as many
// Windows program names do. It was taken for the end of "(a, b)".
func TestListValuesKeepTheirOwnParentheses(t *testing.T) {
	d := Device{Sensors: map[string][]map[string]any{"installed_apps": {{"name": "7-Zip 24.08 (x64)"}}}}
	for value, want := range map[string]bool{
		"7-Zip 24.08 (x64)":                true,
		"curl, 7-Zip 24.08 (x64)":          true,
		"(curl, 7-Zip 24.08 (x64))":        true,
		"( 7-Zip 24.08 (x64) )":            true,
		"(old) tool, 7-Zip 24.08 (x64)":    true,
		"(old) tool, 7-Zip 24.08 (x86)":    false,
		"7-Zip 24.08 (x64":                 false,
		"(":                                false,
		")":                                false,
		"(curl), (jq), 7-zip 24.08 (X64) ": true,
	} {
		if got := Matches(d, []Rule{{Field: "installed_apps.name", Op: OpIn, Value: value}}, true); got != want {
			t.Errorf("in %q: %v, want %v", value, got, want)
		}
		if got := Matches(d, []Rule{{Field: "installed_apps.name", Op: OpNotIn, Value: value}}, true); got == want {
			t.Errorf("not in %q: %v, want %v", value, got, !want)
		}
	}
}

func TestValuesReadsAttributes(t *testing.T) {
	d := Device{Attributes: map[string]string{"owner": "Finance", "asset_tag": "00104"}}
	for field, want := range map[string][]string{"attr.owner": {"Finance"}, "attr.asset_tag": {"00104"}, "attr.location": nil} {
		if got := Values(d, field); !slices.Equal(got, want) || (got == nil) != (want == nil) {
			t.Errorf("%s: %#v, want %#v", field, got, want)
		}
	}
}
