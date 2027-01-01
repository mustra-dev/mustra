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
