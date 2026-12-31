package server

import (
	"strings"
	"testing"
)

// The flow under the steps is drawn from the steps, so a change to one shows.
func TestPlaybookFlowFollowsTheSteps(t *testing.T) {
	runPageScript(t, `
let draft = [{ kind: "wait", wait_seconds: 5, on_failure: "stop" }], packages = [], canManage = true, flows = [];
const KIND_LABEL = {}, stepBody = () => "", paramsToText = () => "", textToParams = () => ({});
const renderFlow = () => flows.push(draft[0].on_failure + " " + draft[0].wait_seconds);
const field = (f, value, type = "") => ({ dataset: { f, i: "0" }, value, type, on: {}, addEventListener(t, h) { this.on[t] = h; } });
const fail = field("on_failure", "continue"), secs = field("wait_seconds", "90", "number");
const host = { set innerHTML(v) {}, querySelectorAll: q => q === "[data-f]" ? [fail, secs] : [] };
global.document = { getElementById: () => host };
`+staticPart(t, "playbooks.html", "function renderSteps()", "async function editPlaybook")+`
renderSteps(); fail.on.change(); secs.on.input();
done(flows);`, `["stop 5","continue 5","continue 90"]`)
}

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
