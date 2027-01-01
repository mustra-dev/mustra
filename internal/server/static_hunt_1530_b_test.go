package server

import "testing"

// Each message of the live list wrote thousands of rows anew for a few
// heartbeats. Only the cells that say something else are written.
func TestHomeListWritesOnlyWhatChanged(t *testing.T) {
	runPageScript(t, `
const fmtAgo = String, osDisplay = a => a.os;
let writes = 0;
const cell = () => ({ dataset: {}, isConnected: true, set innerHTML(v) { writes++; this.html = v; } });
`+staticPart(t, "index.html", "function agentCells", "function applyAgentFilter")+`
const a = (id, seen, online) => ({ agent_id: id, hostname: id, os: "linux", site: "s", online, last_heartbeat: seen });
const before = [a("x", "1", true), a("y", "1", true)], out = [];
const draw = list => { drawnAgents = list.map(e => ({ id: e.agent_id, cells: agentCells(e), tds: agentCells(e).map(cell) })); };
const update = list => { writes = 0; const ok = updateAgentRows(list, list.map(agentCells)); out.push([ok, writes]); };
draw(before);
update(before);
update([a("x", "2", true), a("y", "1", false)]);
out.push([drawnAgents[0].tds[5].html, drawnAgents[1].tds[0].dataset.sort]);
update([a("y", "1", false), a("x", "2", true)]); // another order: drawn anew
update([a("x", "2", true)]);
drawnAgents.forEach(d => d.tds.forEach(t => { t.isConnected = false; }));
update([a("x", "2", true), a("y", "1", false)]);
done(out);`, `[[true, 0], [true, 2], ["2", 0], [false, 0], [false, 0], [false, 0]]`)
}

// With a filter typed letter by letter, the answer to the first letters is
// the largest and can arrive last. It must not replace the later one.
func TestHuntActivityKeepsTheLatestAnswer(t *testing.T) {
	runPageScript(t, `
const els = {}, asks = [];
globalThis.document = { getElementById: id => els[id] ||= { value: "", checked: false }, querySelectorAll: () => [] };
globalThis.fetch = () => new Promise(r => asks.push(r));
`+staticPart(t, "hunt.html", `let actKind = "process";`, "function syncKindHint")+`
(async () => {
  const first = loadActivity(), second = loadActivity();
  asks[1]({ ok: true, json: async () => ({ events: [], summary: {} }) });
  await second;
  asks[0]({ ok: false });
  await first;
  done(els["act-body"].innerHTML.includes("nothing recorded yet"));
})();`, `true`)
}

// The preview says what a group will cover. The answer to rules that were
// changed since must not be shown as the answer to the ones on the page.
func TestGroupPreviewKeepsTheLatestAnswer(t *testing.T) {
	runPageScript(t, `
const els = {}, asks = [];
globalThis.document = { getElementById: id => els[id] ||= { value: "dynamic" }, querySelectorAll: () => [] };
globalThis.fetch = () => new Promise(r => asks.push(r));
let rules = [{ field: "hostname", op: "contains", value: "a" }];
const currentRules = () => rules, unreadNote = () => "", osDisplay = a => a.os;
`+staticPart(t, "groups.html", "let previewTimer", `document.getElementById("g-members").addEventListener`)+`
(async () => {
  const out = [], count = () => parseInt(els["preview-count"].innerHTML);
  const first = runPreview(), second = runPreview();
  asks[1](answer(200, { matched: 2, total: 9, members: [] }));
  await second;
  asks[0](answer(200, { matched: 7, total: 9, members: [] }));
  await first;
  out.push(count());
  const third = runPreview();
  rules = [];
  await runPreview(); // the last rule was taken away
  asks[2](answer(200, { matched: 7, total: 9, members: [] }));
  await third;
  out.push(els["preview-count"].innerHTML.startsWith("—"));
  done(out);
})();`, `[2, true]`)
}
