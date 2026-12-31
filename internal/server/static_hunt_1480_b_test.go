package server

import (
	"regexp"
	"strings"
	"testing"
)

// fakeDialogPage is as much of a page as openModal needs: elements that can
// be focused, added and removed.
const fakeDialogPage = `
const listeners = [];
class El {
  constructor(name) { this.name = name; this.attrs = {}; this.on = []; this.isConnected = true; this.disabled = false; }
  setAttribute(k, v) { this.attrs[k] = v; }
  addEventListener(t, f) { this.on.push([t, f]); }
  focus() { document.activeElement = this; }
  checkVisibility() { return true; }
  contains(x) { return x === this || (this.kids || []).includes(x); }
  remove() { this.isConnected = false; if (document.modal === this) document.modal = null; }
}
global.Element = El;
let made = 0;
global.document = { activeElement: null, modal: null, body: { appendChild(w) { document.modal = w; } },
  getElementById: () => document.modal, addEventListener: (t, f) => listeners.push(f), removeEventListener: (t, f) => { const i = listeners.indexOf(f); if (i >= 0) listeners.splice(i, 1); },
  createElement: () => { const w = new El("wrap" + ++made), dialog = new El("dialog"), close = new El("close"), go = new El("go"); w.kids = [dialog, close, go];
    w.querySelector = q => q === ".modal" ? dialog : q === ".modal-close" ? close : go; w.querySelectorAll = () => [close, go]; return w; } };
const press = (key, shiftKey = false) => { let stopped = false; listeners.slice().forEach(f => f({ key, shiftKey, preventDefault() { stopped = true; } })); return stopped; };
const at = () => document.activeElement.name;
`

// A dialog takes the focus, keeps Tab inside and gives the focus back to
// what opened it, however it is closed.
func TestDialogKeepsTheKeyboard(t *testing.T) {
	runPageScript(t, fakeDialogPage+appFunction(t, "openModal")+`
const opener = new El("opener"); opener.focus();
const out = [];
openModal("One", "<p>x</p>"); out.push(at());
document.modal.kids[2].focus(); out.push(press("Tab"), at());
out.push(press("Tab", true), at());
out.push(press("Tab", true)); // from the first to the last is ours, any other Tab the browser's
press("Escape"); out.push(at(), listeners.length);
openModal("Two", ""); document.modal.remove(); out.push(at(), listeners.length);
openModal("Three", "", w => w.kids[2].focus()); out.push(at());
openModal("Four", ""); document.modal.remove(); out.push(at(), listeners.length);
done(out);`, `["dialog",true,"close",true,"go",false,"opener",0,"opener",0,"go","opener",0]`)
}

// What only a click on the row did, a button does too; and Edit takes the
// keyboard to the form it fills, not only the view.
func TestConsoleFormsAreReachedByKeyboard(t *testing.T) {
	read := func(name string) string {
		b, err := staticFS.ReadFile("static/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if !regexp.MustCompile(`<button[^>]*data-open-rule=`).MatchString(read("reveal.html")) {
		t.Error("reveal.html: a rule opens only by clicking its row")
	}
	for file, fn := range map[string][3]string{
		"hunt indicators": {"hunt.html", "function editIOC(", "i-name"}, "hunt signals": {"hunt.html", "function editSignal(", "s-name"},
		"playbooks": {"playbooks.html", "async function editPlaybook(", "f-name"}, "connect": {"connect.html", "function edit(", "e-name"},
		"reports": {"reports.html", "async function editReport(", "f-name"}, "approval policies": {"access.html", "function editPolicy(", "p-name"},
		"reveal": {"reveal.html", "function openRule(", "rl-name"},
	} {
		if body := staticPart(t, fn[0], fn[1], "\n}"); !strings.Contains(body, `getElementById("`+fn[2]+`").focus(`) {
			t.Errorf("%s: Edit leaves the focus on the button in the list", file)
		}
	}
	app := read("app.js")
	if _, rest, _ := strings.Cut(app, `input.className = "dt-filter-input"`); !strings.Contains(rest[:300], "aria-label") {
		t.Error("app.js: the column filters have no name")
	}
}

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
