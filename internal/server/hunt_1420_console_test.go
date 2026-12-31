package server

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// appFunction cuts one top-level function out of app.js.
func appFunction(t *testing.T, name string) string {
	t.Helper()
	b, err := staticFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	from := strings.Index(src, "\nfunction "+name+"(")
	if from < 0 {
		t.Fatalf("%s is not in app.js", name)
	}
	to := strings.Index(src[from:], "\n}\n")
	if to < 0 {
		t.Fatalf("%s has no end", name)
	}
	return src[from:from+to] + "\n}\n"
}

func runNode(t *testing.T, script string, out any) {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	raw, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
}

// With the columns in another order, a table still sorts and filters by the
// column that was chosen, and a second refresh leaves the cells under their
// headings.
func TestTableWithMovedColumnsKeepsCellsUnderTheirHeadings(t *testing.T) {
	src := appFunction(t, "initDataTable")
	cut := func(from, to string) string {
		t.Helper()
		a := strings.Index(src, from)
		b := strings.Index(src, to)
		if a < 0 || b < a {
			t.Fatalf("the table code moved: %q", from)
		}
		return src[a:b]
	}
	script := `
class Row {
  constructor(texts) { this.style = {}; this.cells = texts.map(t => ({ textContent: t, dataset: {}, style: {}, parentNode: this })); }
  insertBefore(td, at) { this.cells.splice(this.cells.indexOf(td), 1); this.cells.splice(at ? this.cells.indexOf(at) : this.cells.length, 0, td); }
}
const rows = [new Row(["b-host", "linux", "1"]), new Row(["a-host", "windows", "2"])];
const state = { order: [1, 0, 2], hidden: [], filters: {}, sortCol: 0, sortDir: 1 };
const originalHeaders = [0, 1, 2].map(() => ({ style: {}, _dtFilterCell: { style: {} } }));
const headRow = { appendChild() {} }, filterRow = headRow, cappedNote = {}, capped = false;
const table = { tBodies: [{ appendChild(r) { rows.splice(rows.indexOf(r), 1); rows.push(r); } }], dispatchEvent() {} };
const dataRows = () => [...rows];
` + cut("  // A row's cells in the page's own", "  // --- filter row ---") +
		cut("  function applyFilter() {", "  // --- sort ---") +
		cut("  // --- sort ---", "  originalHeaders.forEach((th, idx) => {\n    th.classList.add(\"dt-sortable\")") +
		cut("  function applyOrderAndVisibility() {", "  // --- columns popover ---") + `
const look = () => { applyOrderAndVisibility(); applySort(); applyFilter();
  return rows.filter(r => r.style.display !== "none").map(r => r.cells.map(c => c.textContent).join("|")).join(" "); };
const out = [look(), look()];
state.filters = { 0: "a-host" }; out.push(look());
state.hidden = [0]; out.push(look());
console.log(JSON.stringify(out));`
	var got []string
	runNode(t, script, &got)
	want := []string{"windows|a-host|2 linux|b-host|1", "windows|a-host|2 linux|b-host|1", "windows|a-host|2", "windows|a-host|2 linux|b-host|1"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("look %d: %q, want %q", i, got[i], want[i])
		}
	}
}

// Many endpoints handed to another page do not go into the address, which
// the server refuses past 64 KB; a list that is gone chooses nobody.
func TestManyEndpointsAreHandedOverOutsideTheAddress(t *testing.T) {
	script := `
const kept = {}; let toast = "";
globalThis.sessionStorage = new Proxy({ setItem: (k, v) => { kept[k] = v; }, getItem: k => kept[k] ?? null, removeItem: k => { delete kept[k]; } }, { ownKeys: () => Object.keys(kept), getOwnPropertyDescriptor: () => ({ enumerable: true, configurable: true }) });
globalThis.window = { location: { search: "" } };
const showToast = m => { toast = m; };
` + appFunction(t, "agentsParam") + appFunction(t, "handedAgents") + `
const ids = n => Array.from({ length: n }, (_, i) => "agt-" + i);
const go = p => { window.location.search = "?" + new URLSearchParams({ agents: p }); const l = handedAgents(); return l.length; };
const none = handedAgents(), few = agentsParam(ids(3)), many = agentsParam(ids(5000));
const out = [none === null, few, go(few), many.length < 40, go(many), toast === ""];
sessionStorage.removeItem("mustra-agents:" + many);
out.push(go(many), toast !== "");
console.log(JSON.stringify(out));`
	var got []any
	runNode(t, script, &got)
	raw, _ := json.Marshal(got)
	if want := `[true,"agt-0,agt-1,agt-2",3,true,5000,true,0,true]`; string(raw) != want {
		t.Errorf("got %s\nwant %s", raw, want)
	}
}
