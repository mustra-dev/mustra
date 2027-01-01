package server

import "testing"

const pageStub = `
const els = {}, said = [], calls = [], el = id => els[id] ||= { id, value: "", hidden: false, options: [], innerHTML: "", textContent: "", placeholder: "",
  addEventListener(_, f) { this.on = f; }, querySelectorAll: () => [], closest: () => null };
const document = { getElementById: el, querySelectorAll: () => rows };
let rows = [], reply;
const showToast = (m, k) => said.push(m), fetch = async (u, o) => { calls.push((o?.method || "GET") + " " + u + (o?.body ? " " + o.body : "")); return reply; };
`

const groupsStub = pageStub + `
const initDataTable = () => null, loadGroups = () => {}, schedulePreview = () => {}, addRule = () => {}, confirm = () => true;
class Option { constructor(t, v) { this.textContent = t; this.value = v; this.dataset = {}; } remove() { const o = els["g-members"].options; o.splice(o.indexOf(this), 1); } }
el("g-members").add = function (o) { this.options.push(o); };
Object.defineProperty(el("g-members"), "selectedOptions", { get() { return this.options.filter(o => o.selected); } });
let allGroups = [], fleet = [], canManage = true, editingID = null, nextRowGroup = 1, fields = [];
const rule = (field, op, value) => ({ querySelector: q => ({ ".r-field": { value: field, selectedOptions: [{ textContent: field }] }, ".r-op": { value: op }, ".r-value": { value }, ".r-group": { value: "" } })[q] });
`

func TestGroupEditorRefusesARuleWithoutAValue(t *testing.T) {
	runPageScript(t, groupsStub+staticPart(t, "groups.html", "function currentRules", "// Debounced")+
		staticPart(t, "groups.html", `document.getElementById("g-save").addEventListener`, "</script>")+`
const resetBuilder = () => { el("g-status").textContent = ""; };
(async () => {
  reply = answer(200, {}); el("g-name").value = "n"; el("g-kind").value = "dynamic"; el("g-match").value = "all";
  rows = [rule("os", "equals", "linux"), rule("site", "equals", "")];
  await els["g-save"].on(); const refused = [calls.length, el("g-status").textContent];
  rows = [rule("os", "equals", "linux"), rule("site", "exists", "")];
  await els["g-save"].on();
  done([refused, calls.length, el("g-status").innerHTML]);
})();`, `[[0, "the rule on site has no value: fill it in or remove it"], 1, "<span class=\"u-c-ok\">saved</span>"]`)
}

func TestGroupEditorKeepsMembersItCannotList(t *testing.T) {
	runPageScript(t, groupsStub+staticPart(t, "groups.html", "function selectMembers", "async function loadGroups")+`
const names = () => el("g-members").options.map(o => o.value + (o.selected ? "*" : ""));
const early = (selectMembers(["a", "b"]), names());
el("g-members").options = [new Option("A", "a"), new Option("C", "c")];
const listed = (selectMembers(["a", "b"]), names());
done([early, listed, (selectMembers([]), names())]);`, `[["a*", "b*"], ["a*", "c", "b*"], ["a", "c"]]`)
}

func TestGroupDeleteSaysWhatHappened(t *testing.T) {
	runPageScript(t, groupsStub+`
const button = { dataset: { delete: "g1" }, addEventListener(_, f) { this.on = f; } };
let resets = 0; const resetBuilder = () => { resets++; editingID = null; }, editGroup = () => {}, describeRules = () => "", unread = [], unreadNote = () => "";
el("groups-body").querySelectorAll = q => q.includes("delete") ? [button] : [];
allGroups = [{ id: "g1", name: "n", kind: "static" }]; editingID = "g1";
`+staticPart(t, "groups.html", "function renderGroups", "function describeRules")+`
renderGroups();
(async () => {
  reply = answer(403, "this group decides access\n"); await button.on(); const kept = resets;
  reply = answer(200, { disabled_enforce_policies: 2, disabled_playbooks: 1 }); await button.on();
  done([kept, resets, said]);
})();`, `[0, 1, ["this group decides access", "Turned off, because they targeted this group. Enforce policies: 2, playbooks: 1"]]`)
}
