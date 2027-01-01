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
