package server

import "testing"

// A refused acknowledge looked like a button that does nothing.
func TestRefusedAcknowledgeSaysSo(t *testing.T) {
	runPageScript(t, changeHelpers(t)+`
let click; const b = { dataset: { rulefAck: "f", val: "true" }, addEventListener: (_, f) => { click = f; } }, body = { querySelectorAll: () => [b] };
const loadRuleFindings = () => out.push("listed"), jsonPost = (url, body) => fetch(url, { method: "POST" });
`+staticPart(t, "hunt.html", `  body.querySelectorAll("[data-rulef-ack]")`, "\n}\n")+`
(async () => { await click(); done([out, sent]); })();`, `[["error: not yours", "listed"], ["POST /api/hunt/rule-findings/f/ack"]]`)
}

func TestRefusedRefreshAndEvaluateSaySo(t *testing.T) {
	runPageScript(t, changeHelpers(t)+`
const on = {}, document = { getElementById: id => ({ addEventListener: (_, f) => { on[id] = f; } }) };
const loadExploitability = async () => {}, loadRisk = async () => {}, loadAlerts = () => out.push("listed");
`+staticPart(t, "risk.html", `document.getElementById("ex-refresh").addEventListener`, "let lvData")+
		staticPart(t, "dashboards.html", `document.getElementById("al-eval")`, "\n")+`
(async () => { await on["ex-refresh"](); await on["al-eval"](); code = 200; await on["al-eval"](); done(out); })();`,
		`["error: not yours", "error: not yours", "listed", "listed"]`)
}

// The server refuses in plain text; the drawer said "Unexpected token".
func TestRefusedPatchFromRiskSaysWhy(t *testing.T) {
	runPageScript(t, `
const confirm = () => true, status = {}, parkedNote = () => "", activeCveGroup = { devices: new Set(["a"]), cve_ids: ["CVE-1"], vuln_id: "V" };
let click; const onClickOnce = (_, f) => { click = f; }, document = { getElementById: id => id === "cve-action-status" ? status : { addEventListener: (_, f) => { click = f; } } };
let reply = "outside your groups\n";
const fetch = async () => ({ ok: typeof reply !== "string", text: async () => reply, json: async () => typeof reply === "string" ? JSON.parse(reply) : reply });
`+staticPart(t, "risk.html", `onClickOnce(document.getElementById("cve-deploy-now-btn")`, `document.getElementById("cve-schedule-btn")`)+`
(async () => { await click(); const no = status.innerHTML; reply = { started: ["a"] }; await click(); done([no, status.innerHTML]); })();`,
		`["<span class=\"u-c-off\">failed: outside your groups</span>", "<span class=\"u-c-ok\">1 started</span>"]`)
}

func TestSeveritySortsWorstFirst(t *testing.T) {
	runPageScript(t, staticPart(t, "risk.html", "const sevOrder", "async function loadRisk")+`
done(["low", undefined, "medium", "critical", "high"].sort((a, b) => sevSort(a) - sevSort(b)));`,
		`["critical", "high", "medium", "low", null]`)
}

// A dashboard that does not load, or loads after another was chosen, must
// not leave a form that saves one dashboard over the other.
func TestDashboardEditorHoldsOnlyWhatItLoaded(t *testing.T) {
	runPageScript(t, `
const els = {}, document = { getElementById: id => els[id] ||= { value: "", textContent: "" } };
const renderEditPanels = () => {}, wait = {};
let editing = null, editPanels = [];
const fetch = url => new Promise(r => { wait[url.split("/").pop()] = r; });
`+staticPart(t, "dashboards.html", "function blankPanel()", "async function columnsFor")+`
const db = n => answer(200, { dashboard: { name: n, panels: [{ title: n }] } });
const now = () => [editing, els["e-name"].value, editPanels.map(p => p.title).join(), !!els["edit-save"].disabled, els["e-error"].textContent];
(async () => {
  const seen = [];
  openEditor("a"); wait.a(db("A")); await tick(); seen.push(now());
  openEditor("b"); seen.push(now()); wait.b(answer(500, "database is away\n")); await tick(); seen.push(now());
  openEditor("c"); openEditor("d"); wait.d(db("D")); await tick(); wait.c(db("C")); await tick(); seen.push(now());
  openEditor("e"); openEditor(null); wait.e(db("E")); await tick(); seen.push(now());
  done(seen);
})();`, `[["a", "A", "A", false, ""], ["b", "", "", true, ""], ["b", "", "", true, "This dashboard could not be loaded: database is away"],
		["d", "D", "D", false, ""], [null, "", "", false, ""]]`)
}

func TestDashboardViewShowsTheLastChoice(t *testing.T) {
	runPageScript(t, `
const els = {}, document = { getElementById: id => els[id] ||= { value: "", textContent: "" } };
const wirePanels = () => {}, paintIcons = null, fmtTime = () => "", renderPanel = () => "", wait = {};
let viewing = null;
const fetch = url => new Promise(r => { wait[url.split("/")[3]] = r; });
`+staticPart(t, "dashboards.html", "async function openView", "async function setHomePref")+`
const data = n => { const d = { name: n, panels: [] }; return { ...answer(200, JSON.stringify(d)), json: async () => d }; };
(async () => { openView("a"); openView("b"); wait.b(data("B")); await tick(); wait.a(data("A")); await tick(); done(els["view-title"].textContent); })();`, `"B"`)
}

// Clearing the form also clears its status line, so "saved" goes elsewhere.
func TestSavedIsSaid(t *testing.T) {
	const form = `
const els = {}, on = {}, window = { location: {} };
const document = { getElementById: id => els[id] ||= { value: "x", checked: true, textContent: "", addEventListener: (_, f) => { on[id] = f; } } };
`
	for _, c := range []struct{ name, script, want string }{
		{"indicator", form + `const syncKindHint = () => {}, load = () => {}; let editingIOC = "i";` +
			staticPart(t, "hunt.html", "function resetIOC", "// --- recorder activity") + `const press = on["i-save"];`,
			`["ok: Indicator saved. Press Hunt now to check the fleet."]`},
		{"signal", form + `const loadSignals = () => {}; let editingSignal = "s";` +
			staticPart(t, "hunt.html", "function editSignal", `document.getElementById("s-example")`) +
			staticPart(t, "hunt.html", `document.getElementById("s-save")`, `document.getElementById("s-test")`) + `const press = on["s-save"];`,
			`["ok: Signal saved."]`},
		{"enforce policy", form + `els["p-group"] = { selectedOptions: [{ dataset: {} }] };
const chooseGroups = () => {}, setQuarantine = chooseGroups, syncModeWarning = chooseGroups, renderKindForm = chooseGroups, load = chooseGroups;
let editTurn = 0, editing = null, draftSettings = [], draftKind = "", draftConfig = null;` +
			staticPart(t, "enforce.html", "function resetEditor", "// --- Ring rollouts") + `const press = savePolicy;`,
			`["ok: Policy saved."]`},
	} {
		t.Run(c.name, func(t *testing.T) {
			runPageScript(t, changeHelpers(t)+`code = 200; reply = {};`+c.script+`(async () => { await press(); done(out); })();`, c.want)
		})
	}
}

// Deleted while it is open in the form, a signal would be saved to nothing.
func TestDeletingTheSignalBeingEditedClosesIt(t *testing.T) {
	runPageScript(t, changeHelpers(t)+`
let click; const b = { dataset: { sigDel: "x" }, addEventListener: (_, f) => { click = f; } }, body = { querySelectorAll: () => [b] };
const signalsList = [{ id: "x", name: "n" }], loadSignals = () => {}, loadSignalFindings = () => {}, editSignal = () => out.push("closed"); let editingSignal = "x";
`+staticPart(t, "hunt.html", `  body.querySelectorAll("[data-sig-del]")`, "\n}\nfunction editSignal")+`
(async () => { await click(); code = 204; await click(); editingSignal = "y"; await click(); done(out); })();`, `["error: not yours", "closed"]`)
}

// The list stops at a limit, so the server does the narrowing by name, and
// the page says there is more.
func TestRevealResultsSayTheyAreCut(t *testing.T) {
	runPageScript(t, `
const els = {}, body = { closest: () => null, querySelectorAll: () => [] };
const document = { getElementById: id => els[id] ||= id === "results-body" ? body : { value: "", textContent: "" } };
const patternNames = {}, fmtAgo = String, initDataTable = () => ({ refresh: part => { cut = part; } });
let cut = null, asked = [], wait = [];
const fetch = url => { asked.push(url); return new Promise(r => wait.push(r)); };
`+staticPart(t, "reveal.html", "const foundOf", "function fmtSize")+`const fmtSize = String;
const m = host => ({ agent_id: host, hostname: host, path: "/x" });
(async () => {
  loadResults(); wait[0](answer(200, { matches: [m("a"), m("b")], total: 7 })); await tick();
  const first = [els["results-status"].textContent, cut];
  els["rf-endpoint"].value = "Web 1"; loadResults(); els["rf-endpoint"].value = "web-01"; loadResults();
  wait[2](answer(200, { matches: [m("web-01")], total: 1 })); await tick(); wait[1](answer(200, { matches: [], total: 0 })); await tick();
  done([first, els["results-status"].textContent, cut, asked[1]]);
})();`, `[["2 finding(s) · only the first 2 of 7 are listed; narrow the filters to see the others", true], "1 finding(s)", false, "/api/reveal/results?host=Web+1"]`)
}
