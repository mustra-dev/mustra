package server

import (
	"strings"
	"testing"
)

func TestStopManagingReportsARefusal(t *testing.T) {
	runPageScript(t, `
const toasts = [], showToast = (m, k) => toasts.push([m, k]), confirm = () => true;
let loads = 0, click, status = 500; const loadManaged = () => loads++;
const body = { querySelectorAll: () => [{ dataset: { mcDel: "mc-1" }, addEventListener: (_, f) => { click = f; } }] };
global.fetch = async () => answer(status, "database is away\n");
`+staticPart(t, "certificates.html", `  body.querySelectorAll("[data-mc-del]")`, `  const dt = initDataTable(body.closest("table"), { storageKey: "cert-renewals" })`)+`
(async () => { await click(); const refused = toasts.length && toasts[0][1] === "error" && toasts[0][0].includes("database is away");
  status = 204; toasts.length = 0; await click(); done([refused, toasts.filter(x => x[1] === "error").length, loads]); })();`,
		`[true, 0, 2]`)
}

// A run that needs a second person has not started, so there is none to show.
func TestPlaybookRunWaitingForApprovalSaysSo(t *testing.T) {
	runPageScript(t, `
const out = [], showToast = m => out.push(m), alert = m => out.push("alert " + m), confirm = () => true, showRun = id => out.push("run " + id);
const playbooks = [], KIND_LABEL = {}, load = async () => {}; let code, body;
global.fetch = async () => answer(code, JSON.stringify(body));
`+staticPart(t, "playbooks.html", "async function runNow", "async function deletePlaybook")+`
(async () => { [code, body] = [202, { approval_required: true, message: "Waiting for approval" }]; await runNow("p", {});
  [code, body] = [200, { run_id: "r1" }]; await runNow("p", {}); done(out); })();`,
		`["Waiting for approval", "run r1"]`)
}

// The form closes on a save, and what it said in its status line with it.
func TestSavesAreConfirmed(t *testing.T) {
	const page = `
const toasts = [], showToast = (m, k) => toasts.push([m, k]), els = {};
const document = { querySelectorAll: () => [], querySelector: () => null, getElementById: id => els[id] ||= { value: "x", dataset: {}, selectedOptions: [{ dataset: {} }], checked: true, focus() {}, addEventListener(_, f) { this.click = f; } } };
let editing = null, savingReport = false, draft = [{}]; const load = async () => {}; let status = 200;
global.fetch = async () => answer(status, status === 200 ? "{}" : "a name is needed");
`
	const reset = `const resetEditor = () => { document.getElementById("f-status").textContent = ""; };
`
	const ends = `
(async () => { await save(); const ok = JSON.stringify(toasts); status = 400; await save(); done([ok, toasts.length, document.getElementById(line).textContent]); })();`
	runPageScript(t, page+reset+staticPart(t, "playbooks.html", "async function savePlaybook", "async function runNow")+
		`const line = "f-status", save = savePlaybook;`+ends, `["[[\"Playbook saved\",\"ok\"]]", 1, "a name is needed"]`)
	runPageScript(t, page+reset+staticPart(t, "reports.html", "async function saveReport", "async function runReport")+
		`const line = "f-status", save = () => saveReport(false);`+ends, `["[[\"Report saved\",\"ok\"]]", 1, "a name is needed"]`)
	runPageScript(t, page+`let editingMachine = null; const readVars = () => ({}), fillVars = () => {}, loadMachines = async () => {};
`+staticPart(t, "provisioning.html", "async function send(", "async function loadAll")+onClickOnceJS(t)+staticPart(t, "provisioning.html", "let machineTurn", "// --- installs")+
		`const line = "m-status", save = () => document.getElementById("m-save").click();`+ends, `["[[\"Machine saved\",\"ok\"]]", 1, "not saved: a name is needed"]`)
}

// Without steps there is no flow to draw: not that of the playbook edited
// before, nor of the step just removed.
func TestFlowFollowsTheSteps(t *testing.T) {
	runPageScript(t, `
const document = { getElementById: () => ({}) }, draft = []; let drawn = 0; const renderFlow = () => drawn++;
`+staticPart(t, "playbooks.html", "function renderSteps()", "  host.innerHTML = draft.map")+`}
renderSteps(); done(drawn);`, `1`)
}

// A list that could not be read is not an empty one.
func TestListsThatFailToLoadSaySo(t *testing.T) {
	const page = `
const els = {}, document = { getElementById: id => els[id] ||= {} }, location = { search: "" };
let groups, packages, messages, policies, questions, sources, editing;
const none = () => {}, listedOf = none, renderGroupOptions = none, renderSteps = none, renderSections = none, loadTriggers = none;
let status = 500; global.fetch = async () => answer(status, status === 200 ? { json: 1 } : "database is away");
const go = async (...ids) => { const out = []; for (status of [500, 200]) { await load(); for (const id of ids) out.push(els[id].innerHTML.replace(/<[^>]*>/g, "").trim()); } done(out); };
`
	runPageScript(t, page+`let playbooks = [], runs = [], runsTotal = 0;
`+staticPart(t, "playbooks.html", "let loadFailed", "\n")+"\n"+staticPart(t, "playbooks.html", "async function load()", "function scheduleLabel")+
		staticPart(t, "playbooks.html", "function renderPlaybooks()", "// --- the live run view")+`go("pb-body", "runs-body");`,
		`["could not load: database is away", "could not load: database is away", "Nothing yet — write one below, or load the example.", "no runs yet"]`)
	runPageScript(t, page+`let reports = [], runs = [], runsTotal = 0;
`+staticPart(t, "reports.html", "let loadFailed", "\n")+"\n"+staticPart(t, "reports.html", "async function load()", "function scheduleLabel")+
		staticPart(t, "reports.html", "function renderReports()", "async function showRun")+`go("rp-body", "runs-body");`,
		`["could not load: database is away", "could not load: database is away", "Nothing yet — write one below, or load the example.", "nothing rendered yet"]`)
}

func TestCappedHistoriesSaySo(t *testing.T) {
	runPageScript(t, staticPart(t, "app.js", "function listedOf(", "// fmtAgo says")+`
done([listedOf(200, 431, "query", "queries"), listedOf(12, 12, "query", "queries"), listedOf(1, undefined, "query", "queries"), listedOf(0, 0, "query", "queries")]);`,
		`["the newest 200 of 431 queries are listed", "12 queries", "1 query", ""]`)
	for file, wants := range map[string][]string{
		"interact.html":     {`listedOf(history.length, total, "query", "queries")`, `dt.refresh(total > history.length)`},
		"provisioning.html": {`listedOf(installs.length, d.total, "install", "installs")`, `dt.refresh((d.total || 0) > installs.length)`},
		"playbooks.html":    {`listedOf(runs.length, runsTotal, "run", "runs")`},
		"reports.html":      {`listedOf(runs.length, runsTotal, "rendering", "renderings")`},
	} {
		b, err := staticFS.ReadFile("static/" + file)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range wants {
			if !strings.Contains(string(b), want) {
				t.Errorf("%s: a capped list does not say so with %s", file, want)
			}
		}
	}
}

// A reimage erases a computer. Two endpoints can have one hostname, a cloned
// one or the record left by an earlier reimage, so the name alone picks none.
func TestReimageDoesNotGuessBetweenEndpointsOfOneName(t *testing.T) {
	runPageScript(t, `
const els = {}, document = { getElementById: id => els[id] ||= { value: "" } }, osLabel = String, fmtAgo = () => "3d ago", syncReimageButton = () => {};
global.fetch = async url => answer(200, url === "/api/agents" ? { agents: [
  { agent_id: "a1", hostname: "LAB-07", os: "windows" }, { agent_id: "a2", hostname: "lab-07", os: "windows", online: true }, { agent_id: "a3", hostname: "web", os: "linux" }] }
  : { data: [{ mac: "02:00:00:00:00:01", name: "eth0" }] });
const getJSON = async url => (await fetch(url)).json();
`+staticPart(t, "provisioning.html", "let agents = []", "\n")+staticPart(t, "provisioning.html", "async function loadAgents", `document.getElementById("r-host").addEventListener`)+`
(async () => { await loadAgents(); const out = [];
  const offered = [...els["r-hosts"].innerHTML.matchAll(/value="([^"]*)"/g)].map(m => m[1]);
  for (const v of ["lab-07", ...offered, "nobody"]) { document.getElementById("r-host").value = v; const a = reimageTarget(); out.push(a && a.agent_id); }
  document.getElementById("r-host").value = "Lab-07"; await pickEndpoint(); out.push(/^2 endpoints/.test(els["r-status"].textContent), els["r-confirm-name"].textContent);
  done(out); })();`, `[null, "a1", "a2", "a3", null, true, "—"]`)
}

// An upload redraws the boot file rows; the URLs typed for other files stay.
func TestUploadKeepsTypedBootFileURLs(t *testing.T) {
	runPageScript(t, `
const status = {}, document = { getElementById: () => status, querySelectorAll: () => rows };
class FormData { append() {} }
let editingImage = { id: "i", family: "ubuntu", assets: {} }, rows = [{ dataset: { assetUrl: "kernel" }, value: "" }, { dataset: { assetUrl: "initrd" }, value: "http://typed" }];
const loadImages = () => {}, renderAssetRows = () => { rows = ["kernel", "initrd"].map(r => ({ dataset: { assetUrl: r }, value: (editingImage.assets[r] || {}).url || "" })); };
global.fetch = async () => answer(200, { id: "i", family: "ubuntu", assets: { kernel: { file_id: "f" } } });
`+staticPart(t, "provisioning.html", "async function uploadAsset", "function openImage")+`
uploadAsset("kernel", { name: "vmlinuz" }).then(() => done(rows.map(r => r.value)));`, `["", "http://typed"]`)
}

// A machine that boots uses its arming up, so the machines are read again
// with the installs.
func TestProvisioningRefreshReadsTheMachines(t *testing.T) {
	runPageScript(t, `
const read = [], loadMachines = async () => { read.push("machines"); }, loadInstalls = async () => { read.push("installs"); };
let hidden = { "section-installs": false, "section-machines": true };
const document = { hidden: false, getElementById: id => ({ hidden: hidden[id] }) };
`+staticPart(t, "provisioning.html", "async function refreshLive()", "async function getJSON")+`
(async () => { await refreshLive(); hidden = { "section-installs": true, "section-machines": false }; await refreshLive();
  hidden["section-machines"] = true; await refreshLive(); done(read); })();`, `["machines", "installs", "machines", "installs"]`)
}

// Not every edition of Windows ships quser.
func TestUsersTemplateWorksWithoutQuser(t *testing.T) {
	b, err := sensorTemplates.ReadFile("sensor_templates/users.json")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "Get-Command quser -ErrorAction SilentlyContinue") {
		t.Error("the Windows command needs quser")
	}
}
