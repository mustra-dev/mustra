package server

import (
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/groups"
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
const headRow = { cells: [...originalHeaders], appendChild(th) { this.cells.splice(this.cells.indexOf(th), 1); this.cells.push(th); } }, filterRow = headRow, cappedNote = {}, capped = false;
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

// The query behind a dashboard mark finds as many endpoints as the mark
// counts, whatever the panel is filtered by.
func TestDashboardLinksListWhatThePanelCounts(t *testing.T) {
	devices := []groups.Device{
		{Hostname: "a", OS: "linux", Site: "HQ (East)", IPs: []string{"10.0.0.1", "192.168.1.1"}, Online: true, Groups: []string{"Servers (all)", "it's IT"}, Managed: true, Attributes: map[string]string{"owner": "ann"}},
		{Hostname: "b", OS: "linux", Site: "HQ (East)", IPs: []string{"10.0.0.2"}, Managed: true},
		{Hostname: "c", OS: "windows", Site: "and", IPs: []string{"192.168.1.3"}, Online: true, Groups: []string{"it's IT"}, Managed: true, Attributes: map[string]string{"owner": "bob"}},
		{Hostname: "d", OS: "windows", Online: true, Groups: []string{"Servers (all)"}},
		{Hostname: "e", OS: "darwin", Site: `the "lab"`, Managed: true, Attributes: map[string]string{"owner": "ann"}},
	}
	rows := make([]map[string]any, len(devices))
	for i, d := range devices {
		rows[i] = map[string]any{"hostname": d.Hostname, "os": d.OS, "site": d.Site, "ips": strings.Join(d.IPs, " "), "online": d.Online, "managed": d.Managed}
		if v, ok := d.Attributes["owner"]; ok {
			rows[i]["attr_owner"] = v
		}
	}
	type mark struct {
		Panel  map[string]any `json:"panel"`
		Group  any            `json:"group"`
		Series any            `json:"series"`
		count  int
	}
	var marks []mark
	filters := [][2]string{{"", ""}, {"os", "win"}, {"os", "!windows"}, {"site", "hq (e"}, {"site", "!hq"}, {"ips", "192."}, {"ips", "!192."}, {"online", "true"}, {"managed", "!true"}, {"attr_owner", "an"}, {"attr_owner", "!ann"}}
	// What a panel and its viewer narrow to, one of each list.
	type narrowed struct {
		filter [2]string
		groups [][]string
	}
	var panels []narrowed
	for _, f := range filters {
		panels = append(panels, narrowed{filter: f})
	}
	for _, in := range [][][]string{{{"Servers (all)"}}, {{"Servers (all)", "it's IT"}}, {{"Servers (all)"}, {"it's IT"}}, {{"cgrp-deleted"}}} {
		panels = append(panels, narrowed{groups: in}, narrowed{[2]string{"os", "win"}, in})
	}
	for _, n := range panels {
		f := n.filter
		in := slices.DeleteFunc(filterRows(slices.Clone(rows), f[0], f[1]), func(row map[string]any) bool {
			d := devices[slices.IndexFunc(devices, func(d groups.Device) bool { return d.Hostname == row["hostname"] })]
			return slices.ContainsFunc(n.groups, func(names []string) bool {
				return !slices.ContainsFunc(names, func(name string) bool { return slices.Contains(d.Groups, name) })
			})
		})
		panel := map[string]any{"source": "endpoints", "filter_column": f[0], "filter_value": f[1], "in_groups": n.groups}
		marks = append(marks, mark{Panel: panel, count: len(in)})
		for _, by := range []string{"os", "site", "attr_owner", "online"} {
			grouped := map[string]any{"group_by": by}
			for k, v := range panel {
				grouped[k] = v
			}
			for _, a := range aggregate(in, by) {
				marks = append(marks, mark{Panel: grouped, Group: a.Label, count: a.Count})
			}
			stacked := map[string]any{"series_by": "site"}
			for k, v := range grouped {
				stacked[k] = v
			}
			for _, bar := range stack(in, by, "site") {
				for _, part := range bar.Parts {
					marks = append(marks, mark{Panel: stacked, Group: seriesKey(seriesPoint{Label: bar.Label, Key: bar.Key}), Series: seriesKey(part), count: part.Value})
				}
			}
		}
	}
	page := func(name string) string {
		b, err := staticFS.ReadFile("static/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	ask := page("interact.html")
	from, to := strings.Index(ask, "const OP_ALIASES"), strings.Index(ask, "// splitGetList splits")
	if from < 0 || to < from {
		t.Fatal("the condition parser moved in interact.html")
	}
	in, _ := json.Marshal(marks)
	script := `globalThis.sx = s => ""; globalThis.safeUrl = u => u;
globalThis.document = { getElementById: () => ({}), createElement: () => ({}), head: { append() {}, appendChild() {} }, documentElement: { getAttribute: () => "" } };
` + page("charts.js") + "\n" + ask[from:to] + `
const OPS = [];
const out = ` + string(in) + `.map(m => {
  const href = m.group == null ? wholeHref(m.panel) : drillHref(m.panel, m.group, m.series);
  const q = decodeURIComponent(href.split("?q=")[1]);
  const conds = q.split(" with ")[1];
  const parsed = conds ? parseConditions(conds) : { rules: [], all: true };
  return { q, rules: parsed.rules, all: parsed.all, error: parsed.error || "" };
});
console.log(JSON.stringify({ out, inert: [
  drillable({ source: "endpoints", group_by: "ips" }), drillable({ source: "endpoints", group_by: "last_seen" }),
  drillableWhole({ source: "endpoints", filter_column: "last_seen", filter_value: "x" }), drillableWhole({ source: "patches" }),
  drillableWhole({ source: "endpoints", in_groups: [["both ' and \""]] }),
  htmlMark({ source: "endpoints", group_by: "os" }, "", "", "", keyOf({ label: "Other", rest: true })).includes("href"),
] }));`
	var got struct {
		Out []struct {
			Q, Error string
			Rules    []groups.Rule
			All      bool
		}
		Inert []bool
	}
	runNode(t, script, &got)
	for i, m := range marks {
		g := got.Out[i]
		if g.Error != "" {
			t.Errorf("%s: %s", g.Q, g.Error)
			continue
		}
		n := 0
		for _, d := range devices {
			if len(g.Rules) == 0 || groups.Matches(d, g.Rules, g.All) {
				n++
			}
		}
		for _, r := range g.Rules {
			if err := r.ValidateQuestion(); err != nil && r.Op != groups.OpGroup {
				t.Errorf("%s: %v", g.Q, err)
			}
		}
		if n != m.count {
			t.Errorf("%s finds %d endpoints, the panel counts %d", g.Q, n, m.count)
		}
	}
	for i, live := range got.Inert {
		if live {
			t.Errorf("mark %d has a link that no query answers", i)
		}
	}
}
