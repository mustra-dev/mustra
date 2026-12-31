package groups

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestFieldsRead(t *testing.T) {
	value := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	rules := []Rule{
		{"hostname", OpContains, "web"},
		{"attr.owner", OpEquals, "it"},
		{"installed_apps.name", OpEquals, "curl"},
		{"", OpGroup, value(RuleGroup{Rules: []Rule{
			{"services.state", OpEquals, "running"},
			{"", OpGroup, value(RuleGroup{Rules: []Rule{{"patches.name", OpNotExists, ""}}})},
		}})},
		{"disks._row", "same_row", value([]Rule{{"disks.mount", OpEquals, "/"}, {"disks.used_pct", OpGT, "90"}})},
	}
	want := map[string]map[string]bool{
		"installed_apps": {"name": true, "version": true},
		"services":       {"state": true},
		"patches":        {"name": true},
		"disks":          {"_row": true, "mount": true, "used_pct": true},
	}
	if got := FieldsRead(rules, "installed_apps.version", "os"); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if got := FieldsRead([]Rule{{"os", OpEquals, "linux"}}); len(got) != 0 {
		t.Errorf("an inventory rule reads %v", got)
	}
}

// What a rule asks for is kept between evaluations, so one rule must never
// be answered with another's.
func TestPreparedRulesDoNotMix(t *testing.T) {
	d := Device{Hostname: "Web-7"}
	for round := range 2 {
		for i := range 3 * maxPrepared {
			host := fmt.Sprintf("web-%d", i)
			for _, r := range []Rule{{"hostname", OpIn, "db-1, " + strings.ToUpper(host)}, {"hostname", OpRegex, "^(?i)" + host + "$"}} {
				if got := Matches(d, []Rule{r}, true); got != (i == 7) {
					t.Fatalf("round %d: %+v matches: %v", round, r, got)
				}
			}
		}
	}
	// The same text as a list and as an expression.
	if !Matches(Device{Hostname: "a.c"}, []Rule{{"hostname", OpIn, "a.c"}}, true) || Matches(Device{Hostname: "abc"}, []Rule{{"hostname", OpIn, "a.c"}}, true) ||
		!Matches(Device{Hostname: "abc"}, []Rule{{"hostname", OpRegex, "a.c"}}, true) {
		t.Error("a list and an expression of the same text were mixed up")
	}
	for _, r := range []Rule{{"hostname", OpRegex, "("}, {"hostname", OpIn, ""}, {"hostname", OpIn, " , "}} {
		if Matches(d, []Rule{r}, true) {
			t.Errorf("%+v matches", r)
		}
	}
}
