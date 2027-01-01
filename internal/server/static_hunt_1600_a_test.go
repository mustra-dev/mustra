package server

import "testing"

// formStub is a document whose elements exist as soon as they are asked for.
const formStub = `
const els = {}, element = id => els[id] ||= { id, value: "", checked: false, hidden: false, innerHTML: "", textContent: "", placeholder: "", disabled: false, dataset: {},
  options: [], selectedOptions: [], handlers: {}, addEventListener(k, f) { this.handlers[k] = f; }, scrollIntoView() {}, focus() {}, append() {}, querySelectorAll: () => [] };
const document = { getElementById: element, querySelectorAll: () => [], addEventListener() {} };
const calls = [], waiting = [];
const fetch = (url, o = {}) => { calls.push([o.method || "GET", url, o.body && typeof o.body === "string" ? JSON.parse(o.body) : null]); return new Promise(r => waiting.push(r)); };
`

func onClickOnceJS(t *testing.T) string {
	return staticPart(t, "app.js", "function onClickOnce", "// flashDone")
}

// The suggested name of a schedule says what it does, so it follows the
// operation until somebody types a name.
func TestScheduleNameFollowsTheOperation(t *testing.T) {
	runPageScript(t, staticPart(t, "deploy.js", "  function suggestScheduleName", "  async function openDeployWindow")+`
const w = { name: "" }, seen = [];
const draw = s => { suggestScheduleName(w, s); seen.push(w.name); };
draw("Firefox · Install"); draw("Firefox · Uninstall");
w.name = "Clean up"; draw("Firefox · Install");
done(seen);`, `["Firefox · Install", "Firefox · Uninstall", "Clean up"]`)
}

// An upload takes minutes. When it ended, its image became the one being
// edited, and Save wrote the form of another image over it.
func TestFinishedUploadLeavesTheOpenImageAlone(t *testing.T) {
	runPageScript(t, formStub+`
class FormData { append() {} }
let editingImage = null; const showToast = () => {}, drawn = [], renderAssetRows = f => drawn.push(f), loadImages = () => {};
`+staticPart(t, "provisioning.html", "async function uploadAsset", "function openImage")+`
(async () => {
  const seen = [], a = { id: "a", family: "ubuntu" }, b = { id: "b", family: "windows" };
  for (const now of [b, null, a]) {
    editingImage = a; drawn.length = 0;
    const up = uploadAsset("kernel", { name: "vmlinuz" });
    editingImage = now; element("i-status").textContent = "";
    waiting.pop()(answer(200, { id: "a", family: "ubuntu", assets: { kernel: {} } })); await up;
    seen.push([editingImage && editingImage.id, drawn.length, element("i-status").textContent]);
  }
  done(seen);
})();`, `[["b", 0, ""], [null, 0, ""], ["a", 1, "uploaded vmlinuz"]]`)
}

// Saving an image answers late too.
func TestSavedImageLeavesTheOpenImageAlone(t *testing.T) {
	runPageScript(t, formStub+`
let editingImage = { id: "a", family: "ubuntu", assets: {} };
let imageTurn = 0, showToast = () => {}; const readVars = () => ({}), renderAssetRows = () => {}, loadImages = () => {};
const send = (m, u) => new Promise(r => { calls.push([m, u]); waiting.push(r); });
`+staticPart(t, "provisioning.html", `onClickOnce(document.getElementById("i-save")`, "// --- machines")+onClickOnceJS(t)+`
(async () => {
  const save = element("i-save").handlers.click();
  editingImage = { id: "b" }; imageTurn++; element("i-status").textContent = "";
  waiting[0]({ data: { id: "a", name: "A" } }); await save;
  done([calls[0], editingImage.id, element("i-title").textContent]);
})();`, `[["PUT", "/api/provisioning/images/a"], "b", ""]`)
}

// Who may not read the provisioning settings was never told that it is off.
func TestProvisioningOffIsSaidToWhoCannotChangeIt(t *testing.T) {
	runPageScript(t, formStub+`
element("pv-off").hidden = true;
`+staticPart(t, "provisioning.html", "function showProvisioningOff", "async function loadAll()")+`
showProvisioningOff(false); const off = element("pv-off").hidden;
showProvisioningOff(true); const isOn = element("pv-off").hidden;
showProvisioningOff(undefined);
done([off, isOn, element("pv-off").hidden]);`, `[false, true, true]`)
}

const threatForm = `
let detailTurn = 0, formArchived = false, lastDetail = null, editable = false, editing = null; const shown = [], location = { hash: "" }, alert = m => shown.push("alert " + m);
const renderDetail = d => shown.push("detail " + d.id);
`

// Saving an archived briefing put it back among the active ones.
func TestEditingAnArchivedBriefingKeepsItArchived(t *testing.T) {
	runPageScript(t, formStub+threatForm+staticPart(t, "threats.html", "// The editor: a new briefing", "</script>")+onClickOnceJS(t)+`
const save = d => { openEditor(d); element("tbf-save").handlers.click(); return calls.pop()[2].archived; };
const brief = archived => ({ id: "tb-1", kind: "custom", custom: { title: "T", cves: [], refs: [], questions: [], rule: {}, archived } });
done([save(brief(true)), save(brief(false)), save({ id: "CVE-1", kind: "kev", title: "K", cves: [], refs: [] }), save(null)]);`,
		`[true, false, false, false]`)
}

// The briefing opened last is the one shown, whatever order answers come in,
// and one that could not be loaded does not leave an empty form to save.
func TestLateBriefingDoesNotReplaceTheOpenOne(t *testing.T) {
	runPageScript(t, formStub+threatForm+`
const loadList = () => {};
`+staticPart(t, "threats.html", "function route()", `document.getElementById("tb-back")`)+
		staticPart(t, "threats.html", "async function loadDetail", "function panel(p)")+`
const openEditor = d => shown.push("edit " + (d ? d.id : "new"));
const at = h => { location.hash = h; route(); };
(async () => {
  at("#a"); at("#b"); waiting[1](answer(200, { id: "b" })); await tick(); waiting[0](answer(200, { id: "a" })); await tick();
  at("#edit/a"); at("#new"); waiting[2](answer(200, { id: "a" })); await tick();
  at("#edit/gone"); waiting[3](answer(404, "no such briefing")); await tick();
  done([shown, lastDetail.id, element("tb-edit-view").hidden, element("tb-detail-view").hidden, element("tb-detail").innerHTML.includes("no such briefing")]);
})();`, `[["detail b", "edit new"], "b", true, false, true]`)
}

const ruleSetForm = `
const refillSelect = () => {}, chooseGroups = () => {}, chosenGroups = () => [], sx = () => "", groups = [], confirm = () => true, showToast = () => {}, loadRules = () => {};
`

// The form stays open after a new rule set is saved; saving it again made a
// second one.
func TestSavingANewRuleSetTwiceMakesOne(t *testing.T) {
	runPageScript(t, formStub+ruleSetForm+staticPart(t, "reveal.html", "// ---- rule sets", "</script>")+onClickOnceJS(t)+`
(async () => {
  const b = element("rs-save"), save = () => b.disabled ? null : b.handlers.click(), sent = () => calls.filter(c => c[0] !== "GET").map(c => c[0] + " " + c[1]);
  element("rs-new").handlers.click();
  const first = save(); save();
  waiting[0](answer(200, { rule_set: { id: "rset-1", name: "PCI" }, rules_updated: 1 })); await first;
  const canDelete = !element("rs-delete").hidden;
  const again = save(); waiting[waiting.length - 1](answer(200, { rule_set: { id: "rset-1", name: "PCI" }, rules_updated: 1 })); await again;
  openRuleSet({ id: "rset-1", name: "PCI", rule_ids: [] }); const late = save();
  openRuleSet({ id: "rset-2", name: "GDPR", rule_ids: [] }); waiting[waiting.length - 1](answer(200, { rule_set: { id: "rset-1", name: "PCI" }, rules_updated: 1 })); await late;
  done([sent(), canDelete, editingSet, element("rs-msg").textContent]);
})();`, `[["POST /api/reveal/rule-sets", "PUT /api/reveal/rule-sets/rset-1", "PUT /api/reveal/rule-sets/rset-1"], true, "rset-2", ""]`)
}

// The answer of a save belongs to the rule it was sent for.
func TestSavingARevealRuleOnceAndForItself(t *testing.T) {
	runPageScript(t, formStub+`
let editing = { id: "" }, savingRule = null; const showToast = () => {}, loadRules = () => {}, readRule = () => ({ id: editing ? editing.id : "" });
`+staticPart(t, "reveal.html", "async function saveRule", `document.getElementById("rl-save")`)+`
(async () => {
  const first = saveRule(), second = await saveRule();
  waiting[0](answer(200, { id: "r1" })); await first;
  const afterNew = editing.id;
  const late = saveRule(); editing = { id: "r2" }; element("rule-editor-status").textContent = "";
  waiting[1](answer(200, { id: "r1" })); const saved = await late;
  done([calls.map(c => c[2].id), second, afterNew, editing.id, saved.id, element("rule-editor-status").textContent]);
})();`, `[["", "r1"], null, "r1", "r2", "r1", ""]`)
}

// Results of the search before must not show under the new one, nor stop it
// from being followed.
func TestQuickSearchShowsItsOwnResults(t *testing.T) {
	runPageScript(t, formStub+`
let quickRule = "q1", quickTimer = 7, quickHash = false, canCollect = false; const foundOf = n => n + " found", stopped = [], clearInterval = t => stopped.push(t);
`+staticPart(t, "reveal.html", "async function pollQuick", "// ---- scans")+`
(async () => {
  const old = pollQuick(); quickRule = "q2"; quickTimer = 8;
  waiting[0](answer(200, { scans: [{ finished_at: "x" }] })); waiting[1](answer(200, { matches: [{ agent_id: "a", path: "/old", count: 1 }], total: 1 })); await old;
  done([element("qs-body").innerHTML, stopped, quickTimer]);
})();`, `["", [], 8]`)
}

// A second press while a report is being saved made a second report, and the
// answer emptied a report opened meanwhile.
func TestSavingAReportOnceAndForItself(t *testing.T) {
	runPageScript(t, formStub+`
let editing = null, savingReport = false, draft = [], reports = []; const reset = [], resetEditor = () => reset.push(1), showToast = () => {}, load = async () => {}, runReport = async () => {};
`+staticPart(t, "reports.html", "async function saveReport", "async function runReport")+`
(async () => {
  const first = saveReport(false); saveReport(false);
  const sent = calls.length;
  waiting[0](answer(200, '{"id":"rep-1"}')); await first;
  const afterNew = reset.length;
  editing = { id: "rep-1" }; const late = saveReport(false); editing = { id: "rep-2" };
  waiting[1](answer(200, '{"id":"rep-1"}')); await late;
  done([sent, afterNew, reset.length, editing.id]);
})();`, `[1, 1, 1, "rep-2"]`)
}

// Cloning a built-in sensor filled in a form that stayed hidden.
func TestCloningABuiltInSensorOpensTheEditor(t *testing.T) {
	runPageScript(t, formStub+`
let editorShown = false; const CS_OSES = [["linux"]], csEditors = { linux: { setValue() {} } }, location = {}, requestAnimationFrame = f => f();
const csCanManage = () => true, csConfirmDiscard = () => true, csReset = () => {}, csLoadOutput = () => {}, csChanged = () => {}, csSetStatus = () => {}, csShowEditor = v => { editorShown = v; };
const sensors = [{ kind: "users", template: { name: "Users", description: "", commands: { linux: "who" }, interval_seconds: 900, timeout_seconds: 30 } }];
`+staticPart(t, "sensors.html", `document.getElementById("sensor-list").addEventListener("click", event => {
  const button = event.target.closest('[data-clone-builtin]')`, "function renderCoverage")+`
element("sensor-list").handlers.click({ target: { closest: () => ({ dataset: { cloneBuiltin: "users" } }) } });
done([editorShown, element("cs-name").value, location.hash]);`, `[true, "Users", "custom"]`)
}

// The endpoint page offers what the role may do: removing an endpoint takes
// deploy.manage, as does Intune, and attributes take groups.manage.
func TestEndpointPageOffersWhatTheRoleMayDo(t *testing.T) {
	runPageScript(t, formStub+`
let agentId = "a", canAttributes = false;
const el = { innerHTML: "", querySelectorAll: () => [], querySelector: () => null };
`+staticPart(t, "endpoint.html", "async function renderAttributes", "</script>")+
		staticPart(t, "endpoint.html", "const removeButton", "function renderActions")+
		staticPart(t, "endpoint.html", "const intuneButtons", "// ---- attributes")+`
(async () => {
  const p = renderAttributes(el); waiting[0](answer(200, { attributes: [{ id: "x", name: "owner", label: "Owner" }], values: { x: "Kim" } })); await p;
  done([/disabled/.test(el.innerHTML), /at-save/.test(el.innerHTML), /Kim/.test(el.innerHTML),
    removeButton(false, "c"), removeButton(true, "c") !== "", intuneButtons({ intune_id: "i" }, false), intuneButtons({ intune_id: "i" }, true) !== ""]);
})();`, `[true, false, true, "", true, "", true]`)
}
