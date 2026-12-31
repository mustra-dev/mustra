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

func TestParseMemberFilter(t *testing.T) {
	for _, c := range []struct {
		filter, group, member string
		ok                    bool
	}{
		{`id eq "g1" and members eq "u1"`, "g1", "u1", true},
		{` ID EQ "g\"1" AND members.value eq "u1" `, `g"1`, "u1", true},
		{`id eq "" and members eq ""`, "", "", true},
		{`id eq "g1" or members eq "u1"`, "", "", false},
		{`id eq "g1" and members eq "u1" and members eq "u2"`, "", "", false},
		{`id eq "g1"`, "", "", false},
		{`id eq "g1" and members eq u1`, "", "", false},
		{`id eq "g\" and members eq "u1"`, "", "", false},
	} {
		group, member, ok := parseMemberFilter(c.filter)
		if ok != c.ok || ok && (group != c.group || member != c.member) {
			t.Errorf("%s: got %q %q %v", c.filter, group, member, ok)
		}
	}
}
