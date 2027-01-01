package server

import "testing"

// The list of targets is rebuilt when the page reloads its data. A choice it
// no longer offers used to fall back to "All online agents".
func TestDeployTargetOutlivesItsOption(t *testing.T) {
	runPageScript(t, `
global.Option = function (text, value) { return { textContent: text, value, dataset: {} }; };
function select() {
  const s = { options: [], value: "", prepend(o) { s.options.unshift(o); }, get selectedOptions() { return s.options.filter(o => o.value === s.value); } };
  Object.defineProperty(s, "innerHTML", { set(h) { s.value = ""; s.options = [...h.matchAll(/<option value="([^"]*)">([^<]*)/g)].map(m => ({ value: m[1], textContent: m[2], dataset: {} })); } });
  return s;
}
const els = { "deploy-target": select(), "sched-target": select() }, document = { getElementById: id => els[id] };
const osLabel = String, addKeptTarget = () => {}, syncTargetMode = () => {}, hostPicks = {};
const web = { agent_id: "w", hostname: "web", os: "linux", site: "east" }, desk = { agent_id: "d", hostname: "desk", os: "windows", site: "" };
let summary = { agents: [web, desk] };
`+staticPart(t, "patches.html", "function distinctTargets", "// --- Specific endpoints")+`
const sel = els["deploy-target"], seen = [];
const now = () => seen.push([sel.value, sel.selectedOptions[0].textContent, parseTargetValue(sel.value, "deploy")]);
renderTargetOptions(); seen.push(sel.options.some(o => o.value === "site:"));
sel.value = "agent:d"; renderTargetOptions(); now();
summary = { agents: [web] }; renderTargetOptions(); now(); renderTargetOptions(); now();
sel.value = ""; renderTargetOptions(); seen.push(sel.options.some(o => o.value === "agent:d"));
done(seen);`, `[false, ["agent:d", "desk", {"target_agent": "d"}],
		["agent:d", "desk (no longer listed)", {"target_agent": "d"}], ["agent:d", "desk (no longer listed)", {"target_agent": "d"}], false]`)
}

func TestDeployPreviewIsOfTheChosenTarget(t *testing.T) {
	runPageScript(t, `
const els = {}, document = { getElementById: id => els[id] ||= { value: "", textContent: "" } }, wait = [];
const parseTargetValue = () => ({}), fetch = () => new Promise(r => wait.push(r));
`+staticPart(t, "patches.html", "let previewTurn", `document.getElementById("deploy-target").addEventListener`)+`
const all = { ok: true, json: async () => ({ matched: 400 }) }, one = { ok: true, json: async () => ({ matched: 1 }) };
(async () => { previewDeploy(); previewDeploy(); wait[1](one); await tick(); wait[0](all); await tick(); done(els["deploy-preview"].innerHTML.slice(0, 20)); })();`,
		`"1 online endpoint(s)"`)
}

// An answer about the typed policy open before must not become the settings
// of the one that is open now: saving would remediate with them.
func TestLateCompileLeavesAnotherPolicyAlone(t *testing.T) {
	runPageScript(t, `
const els = {}, document = { getElementById: id => els[id] ||= {} };
let answerIt, draftKind = "windows_firewall", draftConfig = {}, draftSettings = [], kinds = [];
const fetch = () => new Promise(r => { answerIt = r; }), renderSettings = () => {};
`+staticPart(t, "enforce.html", "function renderKindForm", "  host.hidden = false; actions.hidden = true;")+"}\n"+
		staticPart(t, "enforce.html", "let compileTurn", "// --- Coverage")+`
(async () => {
  compilePreview(); draftKind = ""; draftSettings = [{ name: "own" }]; renderKindForm();
  answerIt(answer(200, '{"settings":[{"name":"firewall"}]}')); await tick();
  done(draftSettings);
})();`, `[{"name": "own"}]`)
}

// Pressing twice, or again after one of several packages failed, must not
// start a deployment that is already running.
func TestDeployWindowSendsEachPackageOnce(t *testing.T) {
	runPageScript(t, `
const go = {}, w = { when: "now" }, pkgs = [{ name: "A" }, { name: "B" }], dlg = { querySelector: () => go }, said = [];
const status = { append: n => said.push(n) }, node = (_, text) => text, check = () => {}, request = p => ({ package_id: p.name }), parkedNote = () => "";
const showDone = () => {}, started = []; let down = true;
const api = async (_, __, req) => { started.push(req.package_id); await tick(); if (req.package_id === "B" && down) throw Error("broker away"); return { run_id: "r" }; };
`+staticPart(t, "deploy.js", "    const sent=new Map();", "    function showDone")+`
(async () => {
  await Promise.all([submit(status), submit(status)]); const first = [started.join(""), go.disabled];
  down = false; await submit(status); done([first, started.join(""), go.disabled, said]);
})();`, `[["AB", false], "ABB", true, ["B: broker away. Not sent: B. Pressing again sends only what is left."]]`)
}

func TestOnClickOnce(t *testing.T) {
	runPageScript(t, staticPart(t, "app.js", "function onClickOnce", "// flashDone shows")+`
let click; const btn = { addEventListener: (_, f) => { click = f; } }, seen = [];
onClickOnce(btn, async () => { seen.push(btn.disabled); await tick(); throw Error("refused"); });
(async () => { await click().catch(() => {}); done([seen, btn.disabled]); })();`, `[[true], false]`)
}

func TestAuditLogShowsTheLastFilter(t *testing.T) {
	runPageScript(t, `
const els = {}, document = { getElementById: id => els[id] ||= { value: "", closest: () => null } }, wait = [], window = {};
const fmtAgo = String, sx = () => "", initDataTable = () => null, SHOWN = 300, fetch = () => new Promise(r => wait.push(r));
`+staticPart(t, "logs.html", "let loadTurn", "// Set while the forwarding form")+`
const of = action => ({ ok: true, status: 200, json: async () => ({ events: [{ action }] }) });
(async () => { load(); load(); wait[1](of("login")); await tick(); wait[0](of("everything")); await tick();
  done([/login/.test(els["audit-body"].innerHTML), /everything/.test(els["audit-body"].innerHTML)]); })();`, `[true, false]`)
}
