package server

import "testing"

const dashboardEditorStub = `
const changeOn = {}, card = v => ({ querySelector: q => { const k = q.match(/data-f="(.*)"/)[1]; return k in v ? { value: v[k] } : null; } });
const groups = [{ id: "g1", name: "Servers" }, { id: "g2", name: "Laptops" }];
`

// A panel written through the API with a highlight on one slice, or limited
// to several groups, lost both when another field was edited.
func TestDashboardEditorKeepsWhatTheAPISet(t *testing.T) {
	runPageScript(t, dashboardEditorStub+`
const editPanels = [{ title: "t", group_ids: ["g1", "gone"], highlight: { op: "gte", value: 5, label: "fail", percent: true } }];
`+staticPart(t, "dashboards.html", "const HL_OPS", "function renderEditPanels")+staticPart(t, "dashboards.html", "function readPanel", "async function saveDashboard")+`
const chosen = html => { const m = html.match(/value="([^"]*)" selected>([^<]*)</); return m ? [m[1], m[2]] : ["", ""]; };
const p = editPanels[0], pick = chosen(groupOptions(p.group_ids));
readPanel(card({ title: "new", chart: "number", source: "endpoints", group_ids: pick[0], hl_op: "gte", hl_value: "5" }), 0);
const kept = [p.title, p.group_ids, p.highlight];
readPanel(card({ group_ids: "g2", hl_op: "" }), 0);
done([pick[1], HL_OPS.map(o => o[0]), highlightLabel({ label: "fail", percent: true }), kept, p.group_ids, p.highlight, chosen(groupOptions(["g2"])), chosen(groupOptions([]))]);`,
		`["Servers or Deleted group (gone)", ["gt","gte","lt","lte","eq","zero","nonzero"], "Highlight when the share (%) of \"fail\"…",
		["new", ["g1", "gone"], {"op": "gte", "value": 5, "label": "fail", "percent": true}], ["g2"], null, ["g2", "Laptops"], ["", ""]]`)
}

func TestSignalTestAndScansSayTheyAreCut(t *testing.T) {
	runPageScript(t, `
const els = {}, on = {}, document = { getElementById: id => els[id] ||= { value: "", querySelectorAll: () => [], addEventListener: (_, f) => { on[id] = f; } } };
const fmtAgo = String, SCAN_STATUS = {}, canManage = false; let reply;
const fetch = async () => ({ ok: true, text: async () => JSON.stringify(reply), json: async () => reply });
`+staticPart(t, "hunt.html", `document.getElementById("s-test").addEventListener`, "async function loadSignalFindings")+
		staticPart(t, "hunt.html", "async function loadYaraScans", "// How far the rules about event logs")+`
(async () => {
  const said = [];
  reply = { objects: ["file"], scanned: 9, hits: [{}, {}], total: 7 }; await on["s-test"](); said.push(els["s-test-out"].innerHTML.match(/<b>.*?<\/p>/)[0]);
  reply = { objects: ["file"], scanned: 9, hits: [{}, {}], total: 2 }; await on["s-test"](); said.push(els["s-test-out"].innerHTML.match(/<b>.*?<\/p>/)[0]);
  reply = { scans: [{ status: "finished", finished_at: "x" }], total: 3 }; await loadYaraScans(); said.push(els["ys-status"].textContent);
  reply = { scans: [{ status: "running" }], total: 1 }; await loadYaraScans(); said.push(els["ys-status"].textContent);
  done(said);
})();`, `["<b>7 would have fired</b>; the newest 2 are listed.</p>", "<b>2 would have fired</b>.</p>", "the newest 1 of 3 scans are listed", "scans running…"]`)
}
