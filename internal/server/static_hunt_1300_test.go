package server

import (
	"encoding/json"
	"io/fs"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// staticPart is a console file from one marker up to the next.
func staticPart(t *testing.T, file, from, to string) string {
	t.Helper()
	b, err := staticFS.ReadFile("static/" + file)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), from)
	part, _, found := strings.Cut(rest, to)
	if !ok || !found {
		t.Fatalf("%s: %q or %q moved", file, from, to)
	}
	return from + part
}

// runPageScript runs console code under node; the script ends with a call of
// done(value), which is compared as JSON.
func runPageScript(t *testing.T, script, want string) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	raw, err := exec.Command(node, "-e", `const done = v => console.log(JSON.stringify(v));
const escapeHtml = v => String(v ?? "").replace(/[&<>"]/g, c => "&#" + c.charCodeAt(0) + ";");
const tick = (ms = 0) => new Promise(r => setTimeout(r, ms));
const answer = (status, body) => ({ ok: status < 300, status, text: async () => String(body), json: async () => body });
`+script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	var got, wanted any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	if err := json.Unmarshal([]byte(want), &wanted); err != nil {
		t.Fatal(err)
	}
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(wanted)
	if string(g) != string(w) {
		t.Errorf("got  %s\nwant %s", g, w)
	}
}

func TestConsolePagesAvoidKnownMistakes(t *testing.T) {
	for what, re := range map[string]*regexp.Regexp{
		"links to /endpoint?id=, which is a 404; use /endpoint/<id>": regexp.MustCompile(`/endpoint\?id=`),
		"ignores a refused delete; use deleteNow":                    regexp.MustCompile(`commit: async \(\) => \{ await fetch\(`),
	} {
		err := fs.WalkDir(staticFS, "static", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".html") && !strings.HasSuffix(path, ".js") {
				return err
			}
			b, err := staticFS.ReadFile(path)
			if err == nil && re.Match(b) {
				t.Errorf("%s %s", path, what)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// A delete the server refuses brings the row back and says why.
func TestUndoableReportsARefusedDelete(t *testing.T) {
	runPageScript(t, `
const el = () => ({ classList: { add() {}, remove() {} }, setAttribute() {}, addEventListener() {}, animate() {}, querySelector: () => el() });
global.document = { getElementById: () => el(), addEventListener() {}, removeEventListener() {} };
global.window = { addEventListener() {} };
Object.defineProperty(globalThis, "navigator", { value: { platform: "" }, configurable: true });
global.requestAnimationFrame = f => f();
const log = [], showToast = (text, kind) => log.push(kind + ": " + text);
let status = 403; global.fetch = async (url, o) => { log.push(o.method + " " + url + " " + o.keepalive); return answer(status, "you may not\n"); };
`+staticPart(t, "app.js", "const pendingUndo", "window.addEventListener(\"pagehide\"")+`
(async () => {
  const go = () => { undoable({ text: "x", hide: () => log.push("hide"), restore: () => log.push("restore"), commit: async () => { await deleteNow("/api/x"); log.push("reload"); } }); pendingUndo.finish(); return tick(5); };
  await go(); status = 204; await go();
  done(log);
})();`, `["hide","DELETE /api/x true","restore","error: Not deleted: you may not","hide","DELETE /api/x true","reload"]`)
}

func TestCappedListsSaySo(t *testing.T) {
	runPageScript(t,
		staticPart(t, "integrity.html", "function changesShown", "function render(filter)")+
			staticPart(t, "hunt.html", "function listedOf", "function renderTiles")+`
done([changesShown(30, 30, 550), changesShown(500, 511, 900),
  noChangesText({ hideExpected: true }, 0).slice(0, 23), noChangesText({ hideExpected: true }, 9), noChangesText({ q: "x" }, 9), noChangesText({ onlyOpen: true }, 9),
  listedOf(3, 3, "3 sighting(s)"), listedOf(500, 620, "620 sighting(s)")]);`,
		`["30 shown of 550", "newest 500 of 511 matching shown, 900 recorded; narrow the filter to see older ones",
		"no changes detected yet", "every recorded change was expected: a deployment mustra ran or a label explains it", "no change matches the filter", "no change matches the filter",
		"3 sighting(s)", "620 sighting(s); the first 500 are listed, open ones first"]`)
}

// One failed load of the groups is not remembered, and never leaves "every
// endpoint" as the only choice.
func TestSuppressDialogNeedsTheGroups(t *testing.T) {
	runPageScript(t, `
let groupsCache = null, data = null, status = 503; const log = [];
const showToast = (text, kind) => log.push(kind + ": " + text), openModal = (title, html) => log.push(title + " " + html.includes(">Servers<"));
global.fetch = async () => answer(status, status === 200 ? { groups: [{ id: "g", name: "Servers" }] } : "busy");
`+staticPart(t, "anomalies.html", "async function computerGroups", "// Pick a package, then hand")+`
(async () => { await suppressDialog(""); status = 200; await suppressDialog(""); done(log); })();`,
		`["error: Could not load the computer groups: busy", "Suppress anomalies true"]`)
}

func TestSaaSPoliciesAreClearedWithTheExtension(t *testing.T) {
	runPageScript(t, `
const els = {}; global.document = { getElementById: id => els[id] ??= { innerHTML: "", querySelectorAll: () => [] } };
const canManage = true, renderScope = () => {}, fmtN = String, fmtTime = String;
let settingsView = { settings: {}, policies: { windows_reg: "REG", linux_json: "{}", macos_mobileconfig: "<x>" } };
`+staticPart(t, "saas.html", "function renderSetup()", "document.getElementById(\"saas-save\").addEventListener")+`
renderSetup(); const before = els["saas-policies"].innerHTML.includes("REG");
settingsView = { settings: {} }; renderSetup();
done([before, els["saas-policies"].innerHTML.includes("REG"), els["saas-policies"].innerHTML.includes("Upload a package")]);`, `[true, false, true]`)
}

// A tab left before it loaded does not paint over the one opened since.
func TestEndpointTabsDoNotPaintOverEachOther(t *testing.T) {
	runPageScript(t, `
const host = { shown: null, set innerHTML(v) { this.shown = { innerHTML: v }; }, replaceChildren(el) { this.shown = el; } };
global.document = { getElementById: () => host, createElement: () => ({ innerHTML: "" }) };
let procLiveStream = null;
const slow = async el => { await tick(30); el.innerHTML = "overview"; }, fast = async el => { el.innerHTML = "processes"; };
const renderOverview = slow, renderProcessTree = fast;
`+staticPart(t, "endpoint.html", "async function renderTabContent", "function detailRows")+`
(async () => { const first = renderTabContent("overview"); await renderTabContent("processes"); await first; done(host.shown.innerHTML); })();`, `"processes"`)
}

// The Attributes tab sends what was changed, and keeps a value whose option
// was removed.
func TestAttributesTabSendsOnlyChanges(t *testing.T) {
	runPageScript(t, `
const agentId = "a", canAttributes = true, puts = [];
const values = { owner: "ops", seats: "3" };
global.fetch = async (url, o) => { if (o) { puts.push(JSON.parse(o.body)); return answer(200, {}); }
  return answer(200, { values, attributes: [{ id: "owner", kind: "select", options: ["web"] }, { id: "seats", kind: "number" }] }); };
let save; const status = {}, fields = [];
const el = { set innerHTML(h) { this.html = h;
    for (const m of h.matchAll(/<select data-attr="(\w+)">(.*?)<\/select>|<input type="number" data-attr="(\w+)" value="(\w*)">/gs))
      fields.push({ dataset: { attr: m[1] || m[3] }, value: m[1] ? (m[2].match(/value="(\w*)" selected/) || ["", ""])[1] : m[4] }); },
  querySelectorAll: () => fields, querySelector: q => q === "#at-status" ? status : { addEventListener: (_, f) => { save = f; } } };
global.document = { getElementById: id => el.querySelector("#" + id) };
`+staticPart(t, "endpoint.html", "async function renderAttributes", "</script>")+`
(async () => { await renderAttributes(el); const shown = fields.map(f => f.value);
  await save(); const untouched = status.textContent; fields[1].value = "7"; await save(); await save(); fields[0].value = ""; await save();
  done({ shown, untouched, puts }); })();`, `{"shown": ["ops", "3"], "untouched": "nothing changed", "puts": [{"seats": "7"}, {"owner": ""}]}`)
}

// An endpoint that never reported its processes can still be asked for them,
// and a request that broke off says so.
func TestProcessesTabOffersRefreshWithoutASnapshot(t *testing.T) {
	runPageScript(t, `
let click, stream; const agentId = "a", currentTab = () => "processes", fmtAgo = String;
const el = { innerHTML: "", querySelector(q) { return q === "#proc-live" && this.innerHTML.includes('id="proc-live"') ? { addEventListener: (_, f) => { click = f; } } : {}; } };
global.document = { getElementById: id => el.querySelector("#" + id) };
global.EventSource = class { constructor() { stream = this; } close() {} };
global.fetch = async (url, o) => o ? answer(200, { query_id: "q" }) : answer(404, "none");
`+staticPart(t, "endpoint.html", "let procLiveStream", "// buildProcessTree turns")+`
(async () => { await renderProcessTree(el); const offered = !!click; if (click) await click(); await tick(5);
  if (stream) stream.onerror(); await tick(5);
  done([offered, el.innerHTML.includes("connection closed")]); process.exit(0); })();`, `[true, true]`)
}

func TestDeployFormsKeepTheirOwnValues(t *testing.T) {
	runPageScript(t, `
const sel = (...ids) => ({ value: "", options: ids.map(value => ({ value })), querySelector() { const s = this; return s.options.some(o => o.gone) ? { remove() { s.options = s.options.filter(o => !o.gone); } } : null; },
  insertAdjacentHTML(_, h) { this.options.push({ value: h.match(/value="([^"]*)"/)[1], gone: true }); } });
`+staticPart(t, "software.html", "function chooseOrKeep", "// Drawn again when")+
		staticPart(t, "software.html", "function depParamInput", "function readDeployParams")+`
const s = sel("", "a"); const out = [];
chooseOrKeep(s, "a"); out.push(s.value); chooseOrKeep(s, "deleted"); out.push(s.value, s.options.length); chooseOrKeep(s, ""); out.push(s.value, s.options.length);
const id = h => h.match(/id="([^"]*)"/)[1];
out.push(id(depParamInput({ name: "msg", type: "text" })), id(depParamInput({ name: "msg", type: "text" }, "sc-dp-")));
done(out);`, `["a", "deleted", 3, "", 2, "dp-msg", "sc-dp-msg"]`)
	if strings.Contains(staticPart(t, "software.html", "function renderScheduleParams", "function scheduleParamValue"), "depParamInput(p)") {
		t.Error("the schedule form's inputs have the deploy drawer's IDs")
	}
}

// Deleting one entry leaves another one's edit alone, and "saved" is still
// there after the form is cleared.
func TestListActionsKeepTheOpenForm(t *testing.T) {
	for _, c := range []struct{ file, reset string }{
		{"software.html", "resetSchedule()"}, {"software.html", "editTemplate(null)"}, {"eun.html", "reset()"},
	} {
		b, err := staticFS.ReadFile("static/" + c.file)
		if err != nil {
			t.Fatal(err)
		}
		q := regexp.QuoteMeta(c.reset)
		if regexp.MustCompile(`deleteNow\([^\n]*\); ` + q).Match(b) {
			t.Errorf("%s: a delete always runs %s", c.file, c.reset)
		}
		if regexp.MustCompile(`status\.(textContent|innerHTML) = [^\n]*saved[^\n]*\n\s*` + q).Match(b) {
			t.Errorf("%s: %s clears the saved message", c.file, c.reset)
		}
	}
}
