package server

import (
	"strings"
	"testing"
)

func TestConnectFormSaysWhatHappened(t *testing.T) {
	page := staticPart(t, "connect.html", `<select id="e-source">`, "</html>")
	options, _, _ := strings.Cut(page, "</select>")
	for source := range exportSources {
		if !strings.Contains(options, `value="`+string(source)+`"`) {
			t.Errorf("connect.html: an export of %q cannot be edited, its source is not offered", source)
		}
	}
	runPageScript(t, `
const els = {}, log = [];
const el = id => els[id] ||= { id, value: "x", textContent: "", innerHTML: "", options: [], addEventListener(t, f) { this.click = f; }, focus() {} };
global.document = { getElementById: el, addEventListener() {} };
const showToast = (text, kind) => log.push(kind + ": " + text), syncFields = () => {}, load = () => log.push("reload"), chooseSaved = () => {};
let editingID = null, status = 403; global.fetch = async () => answer(status, "no such saved query");
`+staticPart(t, "connect.html", "function reset()", "</script>")+`
(async () => {
  await els["e-save"].click(); log.push(els["e-status"].innerHTML.includes("no such saved query"));
  status = 200; await els["e-save"].click(); done(log);
})();`, `[true,"ok: Export saved","reload"]`)
}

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
