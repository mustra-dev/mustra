package server

import (
	"strings"
	"testing"
)

// These lists are drawn again while their form is open: after another row
// was deleted, tested or switched. Filled through innerHTML they fell back to
// the first entry, which the next save then stored: another integration
// type, a machine without its image, a rule set without its rules.
func TestChoicesSurviveARedraw(t *testing.T) {
	for page, ids := range map[string][]string{
		"settings.html": {"int-kind"}, "provisioning.html": {"m-image", "r-image"}, "mdm.html": {"cmd-profile", "bulk-profile"},
		"reveal.html": {"rf-rule", "rs-rules"}, "hunt.html": {"ys-rules"}, "engage.html": {"s-survey"}, "eun.html": {"s-message"},
	} {
		b, err := staticFS.ReadFile("static/" + page)
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range ids {
			if strings.Contains(string(b), `getElementById("`+id+`").innerHTML =`) || !strings.Contains(string(b), `refillSelect(document.getElementById("`+id+`")`) {
				t.Errorf("%s: fill #%s with refillSelect", page, id)
			}
		}
	}
}
