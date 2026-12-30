package deploy

import (
	"testing"

	"github.com/mustra-dev/mustra/internal/proto"
)

// Debian writes an epoch before many versions, and nobody writes it in a
// constraint: OpenSSH 9.2 did not satisfy ">=9" there.
func TestVersionIgnoresAnEpochOnlyOneSideHas(t *testing.T) {
	for _, c := range []struct {
		have, want string
		ok         bool
	}{
		{"1:9.2p1-2+deb12u10", ">=9", true},
		{"1:9.6p1-3ubuntu13.20", ">=9,<10", true},
		{"1:9.2p1-2+deb12u10", ">=10", false},
		{"5:28.0.1-1~debian.12~bookworm", ">=27", true},
		{"5:26.1.0-1", ">=27", false},
		{"5:28.0.1", "<29", true},
		{"9.2", ">=1:9.0", true},
		// Both have one: it decides, as in dpkg and rpm.
		{"1:1.0", ">2:0.5", false},
		{"2:0.5", ">1:1.0", true},
	} {
		if ok, err := VersionMatches(c.have, c.want); err != nil || ok != c.ok {
			t.Errorf("%s %s: %t, %v; want %t", c.have, c.want, ok, err, c.ok)
		}
	}
}

// One installed app without a version (common on Windows and macOS) made
// every version check on that endpoint an error, whichever app it was about.
func TestRowsLooksOnlyAtTheRowsItIsAbout(t *testing.T) {
	check := proto.DeployCheck{Quantifier: "any", Rows: []proto.DeployPredicate{
		{Field: "name", Operator: "eq", Value: "nginx"}, {Field: "version", Operator: "version", Value: ">=1.20"}}}
	rows := []map[string]any{{"name": "no version"}, {"name": "empty", "version": ""}, {"name": "nginx", "version": "1.26.1"}}
	if ok, err := Rows(rows, check, nil); err != nil || !ok {
		t.Errorf("%t, %v", ok, err)
	}
	if ok, err := Rows(rows[:2], check, nil); err != nil || ok {
		t.Errorf("not installed: %t, %v", ok, err)
	}
	// The app it is about: no version is still no answer.
	if _, err := Rows([]map[string]any{{"name": "nginx"}}, check, nil); err == nil {
		t.Error("a missing version was an answer")
	}
}
