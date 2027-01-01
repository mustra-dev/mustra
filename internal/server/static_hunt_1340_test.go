package server

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// A delete whose answer nobody reads looks done when it was refused.
func TestNoPageIgnoresTheAnswerToADelete(t *testing.T) {
	ignored := regexp.MustCompile(`(?m)^\s*await fetch\([^\n]*method: "DELETE"`)
	err := fs.WalkDir(staticFS, "static", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".html") && !strings.HasSuffix(path, ".js") {
			return err
		}
		b, err := staticFS.ReadFile(path)
		for _, m := range ignored.FindAll(b, -1) {
			t.Errorf("%s: %s; use sendChange", path, strings.TrimSpace(string(m)))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// changeHelpers are app.js's own, with the toast recorded in out.
func changeHelpers(t *testing.T) string {
	return `
const out = [], showToast = (m, k) => out.push(k + ": " + m), alert = m => out.push("alert: " + m), confirm = () => true;
const sent = []; let code = 403, reply = "not yours\n";
global.fetch = async (url, o = {}) => { sent.push((o.method || "GET") + " " + url); return { ...answer(code, typeof reply === "string" ? reply : JSON.stringify(reply)), json: async () => reply }; };
` + staticPart(t, "app.js", "async function sendChange", "// What a schedule list says")
}

// The form of a schedule, list or rule that is still there stays open.
func TestARefusedDeleteKeepsTheForm(t *testing.T) {
	for _, c := range []struct{ name, file, from, to, setup string }{
		{"patch schedule", "patches.html", `  body.querySelectorAll("[data-delete-sched]")`, "  const dt = initDataTable", `
const editingSchedule = { id: "x" }, fillScheduleForm = () => out.push("closed"), loadSchedules = () => {};`},
		{"patch list", "patches.html", `  body.querySelectorAll("[data-ppl-del]")`, "}\nfunction editPolicy", `
const policies = [{ id: "x", name: "n" }], editingPolicy = "x", editPolicy = () => out.push("closed"), loadPolicies = () => {};`},
		{"hunt rule", "hunt.html", `  body.querySelectorAll("[data-rule-del]")`, "  const dt = initDataTable", `
const rulesList = [{ id: "x", name: "n" }], editingRule = rulesList[0], editRule = () => out.push("closed"), loadRules = () => {}, loadRuleFindings = () => {};`},
		{"scan schedule", "hunt.html", `  body.querySelectorAll("[data-yq]")`, "\n}\n", `
const yaraSchedules = [{ id: "x", name: "n" }], yqEditing = "x", closeSchedule = () => out.push("closed"), loadYaraSchedules = () => {};`},
		{"reveal rule", "reveal.html", `document.getElementById("rl-delete").addEventListener`, "async function runRule", `
let editing = { id: "x", name: "n" }; const loadRules = () => {}, loadResults = loadRules, loadScans = loadRules, loadOverview = loadRules;
const document = { getElementById: () => ({ addEventListener: (_, f) => { click = f; }, set hidden(v) { out.push("closed"); } }) };`},
	} {
		t.Run(c.name, func(t *testing.T) {
			runPageScript(t, changeHelpers(t)+`
let click; const btn = { dataset: { deleteSched: "x", pplDel: "x", ruleDel: "x", yq: "delete", id: "x" }, addEventListener: (_, f) => { click = f; } };
const body = { querySelectorAll: () => [btn] };`+c.setup+"\n"+staticPart(t, c.file, c.from, c.to)+`
(async () => { await click(); code = 204; reply = ""; await click(); done([out, sent.length]); })();`,
				`[["error: not yours", "closed"], 2]`)
		})
	}
}

func TestPatchHistoryShowsWhatTheServerAnswers(t *testing.T) {
	runPageScript(t, `
const els = {}, document = { getElementById: id => els[id] ||= { closest: () => null } }, initDataTable = () => null, fmtAgo = v => v;
global.fetch = async () => answer(200, { runs: [{ started_at: "T", schedule_name: "Nightly", target_desc: "all agents", agent_count: 6, triggered_by: "scheduler" }] });
`+staticPart(t, "patches.html", "async function loadHistory", "async function applyPatches")+`
loadHistory().then(() => done(els["history-body"].innerHTML.match(/>[^<]+</g).map(s => s.slice(1, -1).trim()).filter(Boolean)));`,
		`["T", "Nightly", "all agents", "6", "scheduler"]`)
}

// Refused on every endpoint, or held for a second person: neither is an error
// in the page.
func TestDeployNowSaysWhyNothingStarted(t *testing.T) {
	runPageScript(t, changeHelpers(t)+`
let click; const els = {}, document = { getElementById: id => els[id] ||= { value: "all", addEventListener: (_, f) => { click = f; } } };
const parseTargetValue = () => ({}), loadHistory = () => {}, window = {};
`+staticPart(t, "patches.html", `document.getElementById("deploy-now-btn").addEventListener`, "// --- Schedules ---")+`
(async () => { const say = []; els["deploy-plan"] = { value: "" }; els["deploy-target"] = { value: "all", selectedOptions: [] }; els["deploy-override"] = {}; code = 200;
  for (reply of [{ started: null, failed: { web1: "offline" }, target_desc: "all" }, { approval_required: true, message: "Parked for approval" }]) {
    const el = els["deploy-summary"] = {}; await click(); say.push((el.innerHTML || el.textContent).replace(/<[^>]*>/g, "")); }
  done(say); })();`,
		`["0 started, 1 failed: web1 (offline) — target: all", "Parked for approval"]`)
}

// An endpoint whose patches wait for approval is not being patched.
func TestParkedPatchesAreNotStarted(t *testing.T) {
	runPageScript(t, changeHelpers(t)+staticPart(t, "app.js", "async function applyPatchesTo", "// --- Wake-on-LAN")+`
(async () => { const choice = { restart_mode: "always", restart_warn_minutes: 5 }; code = 202; reply = { approval_required: true, message: "Parked" };
  const parked = await applyPatchesTo("a", choice); code = 200; reply = { message: "started" }; done([parked, await applyPatchesTo("a", choice)]); })();`,
		`[{"started": false, "message": "Parked"}, {"started": true, "message": "started · will restart after a 5-minute warning"}]`)
}

func TestAgentUpdatesSayWhatHappened(t *testing.T) {
	runPageScript(t, changeHelpers(t)+`
let click; const els = {}, document = { getElementById: id => els[id] ||= { addEventListener: (_, f) => { click = f; } } };
const setTimeout = () => {}, shownBoxes = () => [{ value: "a" }, { value: "b" }], loadClientStatus = () => {}, loadOverview = () => {};
`+staticPart(t, "agents.html", "async function updateAgents", `document.getElementById("update-all-btn")`)+
		staticPart(t, "agents.html", `document.getElementById("cs-update")`, "function pickedClients")+`
(async () => { const say = [];
  await click(); say.push(els["cs-action-status"].textContent);
  code = 200; reply = { asked: 1, started: 0, results: [{ hostname: "web1", started: false, detail: "not connected" }] };
  await click(); say.push(els["cs-action-status"].textContent);
  code = 202; reply = { approval_required: true, message: "Parked" };
  await click(); say.push(els["cs-action-status"].textContent);
  await updateAgents("a", "web1", null); say.push(els["outdated-status"].textContent); done(say); })();`,
		`["0 of 2 started — not yours", "0 of 2 started — web1: not connected", "0 of 2 started — Parked", "Parked"]`)
}

// Adding a ring draws the form again, with the name typed so far.
func TestPlanNameSurvivesAddingARing(t *testing.T) {
	runPageScript(t, `
const name = { value: "" }, handlers = {}, el = { querySelectorAll: () => [], querySelector: () => name, addEventListener: (k, f) => { handlers[k] = f; },
  set innerHTML(h) { name.value = (h.match(/id="plan-name"[^>]*value="([^"]*)"/) || [])[1]; } };
const plansCache = [{ id: "p", name: "Canary", rings: [] }], plans = async () => plansCache, groups = async () => [];
const selectorLabel = () => "", thresholdLabel = selectorLabel, soakLabel = selectorLabel, showToast = () => {};
const click = async t => { await handlers.click({ target: { matches: s => s === t.sel, dataset: {}, ...t } }); await tick(5); };
`+staticPart(t, "rollouts.js", "  function mountPlans", "  return { mountRollouts")+`
(async () => { mountPlans(el, { canEdit: true }); await tick(5); const seen = [name.value];
  name.value = "Mine"; await click({ id: "plan-add-ring" }); seen.push(name.value);
  await click({ sel: "[data-plan-edit]", dataset: { planEdit: "p" } }); seen.push(name.value);
  name.value = "Canary 2"; await click({ id: "plan-add-ring" }); seen.push(name.value);
  await click({ id: "plan-cancel" }); seen.push(name.value); done(seen); })();`,
		`["", "Mine", "Canary", "Canary 2", ""]`)
}

// The page of a Mac shows, and sends to, that Mac only.
func TestMDMPageKeepsMacsApart(t *testing.T) {
	const page = `
const els = {}, el = () => ({ value: "", textContent: "", hidden: false, dataset: {}, addEventListener() {}, setAttribute() {}, scrollIntoView() {} });
const document = { getElementById: id => els[id] ||= el(), querySelectorAll: () => [] };
let current = null, commandTypes, users, updates; const nop = () => "", can = () => true, toasts = [], showToast = m => toasts.push(m);
const parseJSON = (v, d) => d, when = nop, fact = nop, yesNo = nop, bootstrapText = nop, fmtDate = nop, renderRenew = nop, renderUpdates = nop, renderSendForm = nop, renderCommands = nop, renderUsers = nop, renderList = nop, loadDevices = nop, closeUpdateForm = nop;
const slow = {}, sent = [];
const api = async (m, url) => { if (m === "POST") sent.push(url); const udid = decodeURIComponent(url.split("/")[4]); await tick(slow[udid] || 0); return { data: { device: { udid, device_name: udid }, message: "queued" } }; };
`
	open := staticPart(t, "mdm.html", "const refreshDevice", "function bootstrapText")
	runPageScript(t, page+open+`
(async () => { slow.A = 30; const a = openDevice("A"); await openDevice("B"); await a; const shown = current.udid;
  document.getElementById("cmd-result").textContent = "PIN of B"; document.getElementById("cmd-msg").value = "Call Bo"; slow.A = 0; await openDevice("A");
  done([shown, els["cmd-result"].textContent, els["cmd-msg"].value]); })();`,
		`["B", "", ""]`)
	runPageScript(t, page+open+staticPart(t, "mdm.html", "const sendCommand", `document.getElementById("upd-list")`)+`
(async () => { await openDevice("A"); slow.A = 10; const asked = askUpdates(["one", "two"], "Asked."); await openDevice("B"); await asked;
  done([sent.map(u => u.split("/")[4]), current.udid]); })();`,
		`[["A", "A"], "B"]`)
}

// A refused certificate can be corrected instead of pasted again.
func TestMDMSetupKeepsWhatWasRefused(t *testing.T) {
	runPageScript(t, `
const els = {}, document = { getElementById: id => els[id] ||= { value: id, files: [], addEventListener(_, f) { this.click = f; } } };
let refuse = true; const api = async () => { if (refuse) throw new Error("the key does not match"); }, loadSetup = () => {}, loadDevices = () => {};
`+staticPart(t, "mdm.html", "async function setupCall", `document.getElementById("set-save-org")`)+
		staticPart(t, "mdm.html", `document.getElementById("push-upload")`, `document.getElementById("sign-clear")`)+`
(async () => { const seen = []; for (refuse of [true, false]) { await els["push-upload"].click(); await els["sign-save"].click(); seen.push([els["push-key"].value, els["sign-key"].value, els["push-status"].textContent]); }
  done(seen); })();`,
		`[["push-key", "sign-key", "the key does not match"], ["", "", "saved"]]`)
}

// The list of devices is drawn again on every filter change and while a
// survey runs.
func TestDiscoverSettingsAreNotReverted(t *testing.T) {
	runPageScript(t, `
const els = {}, on = {}, document = { getElementById: id => els[id] ||= { value: "", checked: false, options: [], addEventListener: (k, f) => { on[id + " " + k] = f; } } };
const load = () => {}, canSettings = true, stop = new Error("the list");
global.fetch = async () => answer(200, "");
`+staticPart(t, "discover.html", "let settingsEdited", "\n")+`
let hosts = [], meta = { dns_servers: "10.0.0.1", alert_new: true };
Object.defineProperty(els, "disc-body", { get() { throw stop; } });
`+staticPart(t, "discover.html", "function render() {", "  const body = document.getElementById(\"disc-body\")")+`}
`+staticPart(t, "discover.html", `["disc-dns", "disc-alert"]`, "async function updateDevice")+`
(async () => { render(); const dns = els["disc-dns"], alert = els["disc-alert"], seen = [[dns.value, alert.checked]];
  alert.checked = false; on["disc-alert input"](); render(); seen.push([dns.value, alert.checked]);
  dns.value = "10.0.0.2"; on["disc-dns input"](); await on["disc-save click"](); render(); seen.push([dns.value, alert.checked]); done(seen); })();`,
		`[["10.0.0.1", true], ["10.0.0.1", false], ["10.0.0.2", false]]`)
}
