package server

import (
	"strings"
	"testing"
)

func TestDeletedGroupsAreNamedAsSuchOnAccess(t *testing.T) {
	runPageScript(t, `
let acGroups = [{ id: "g1", name: "Servers" }], acGroupsLoaded = true;
`+staticPart(t, "access.html", "const gName", "// ---- approvals")+`
done(groupNames(["g1", "g2"]));`, `"Servers, <span class=\"hint\" title=\"g2\">deleted group</span>"`)
	page := staticPart(t, "access.html", `<div class="module-section" id="section-policies"`, "</p>")
	for _, m := range gateableModules {
		if !strings.Contains(strings.ToLower(page), m) {
			t.Errorf("access.html does not say that approvals can cover %s", m)
		}
	}
}
