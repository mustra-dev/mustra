package server

import "testing"

// The certificate lists draw their first rows only, so what needs somebody is
// among them, and the search finds the others.
func TestCertificateListsAreCut(t *testing.T) {
	runPageScript(t, `
const values = { "mc-q": "" }, els = {}; let rows = "", part;
const document = { getElementById: id => els[id] ||= { get value() { return values[id] || ""; }, closest: () => ({}), querySelectorAll: () => [], set innerHTML(v) { rows = v; } } };
const stateLabel = {}, mcCanManage = false, caInfo = { cas: {} }, initDataTable = () => ({ refresh: p => { part = p; } });
const managed = Array.from({ length: 450 }, (_, i) => ({ id: "m" + i, name: "cert-" + i, hostname: "host-" + i, state: i === 449 ? "awaiting_approval" : i === 448 ? "failed" : "idle", names: ["n" + i + ".example.com"] }));
`+staticPart(t, "certificates.html", "const LISTED", "let mcCanManage")+staticPart(t, "certificates.html", "const mcFirst", "// --- Inventory and revocation")+`
const out = [], names = () => [...rows.matchAll(/<strong>([^<]*)/g)].map(m => m[1]);
renderManaged(); out.push(names().length, names().slice(0, 3), els["mc-status"].textContent, part);
values["mc-q"] = "N440.Example"; renderManaged(); out.push(names(), els["mc-status"].textContent, part);
values["mc-q"] = "nowhere"; renderManaged(); out.push(rows.includes("nothing matches"));
done(out);`, `[200, ["cert-449", "cert-448", "cert-0"], "the first 200 of 450 listed, 450 managed", true, ["cert-440"], "1 listed, 450 managed", false, true]`)
}
