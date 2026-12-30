package scim

import (
	"slices"
	"testing"
)

func TestParseEqFilter(t *testing.T) {
	for _, c := range []struct {
		filter, attr, value string
		ok                  bool
	}{
		{"", "", "", true},
		{`userName eq "alice"`, "userName", "alice", true},
		{` USERNAME EQ "alice" `, "userName", "alice", true},
		{`externalId eq "a \"b\" \\ c"`, "externalId", `a "b" \ c`, true},
		{`userName eq ""`, "userName", "", true},
		{`userName eq "a" or userName eq "b"`, "", "", false},
		{`userName sw "a"`, "", "", false},
		{`emails[type eq "work"].value eq "a"`, "", "", false},
		{`active eq "true"`, "", "", false},
		{`userName eq "a\"`, "", "", false},
		{`userName eq alice`, "", "", false},
	} {
		attr, value, ok := parseEqFilter(c.filter, "userName", "externalId")
		if attr != c.attr || value != c.value || ok != c.ok {
			t.Errorf("%s: got %q %q %v", c.filter, attr, value, ok)
		}
	}
}

func FuzzParseEqFilter(f *testing.F) {
	f.Add(`userName eq "a\"b"`)
	f.Add(`externalId eq "\ud800"`)
	f.Fuzz(func(t *testing.T, filter string) {
		attr, value, ok := parseEqFilter(filter, "userName", "externalId")
		if !ok && (attr != "" || value != "") {
			t.Errorf("a refused filter names %q %q", attr, value)
		}
		if attr != "" && !slices.Contains([]string{"userName", "externalId"}, attr) {
			t.Errorf("unknown attribute %q", attr)
		}
	})
}
