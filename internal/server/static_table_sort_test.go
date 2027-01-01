package server

import (
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
)

// Clicking a column header sorts it as somebody reads it, run as the browser
// runs it.
func TestTableSort(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	b, err := staticFS.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(b)
	from, to := strings.Index(src, "  // --- sort ---"), strings.Index(src, "  originalHeaders.forEach((th, idx) => {\n    th.classList.add(\"dt-sortable\")")
	if from < 0 || to < from {
		t.Fatal("the sort moved in app.js")
	}
	for _, c := range []struct{ name, in, up, down string }{
		{"versions", "1.21.0|1.9.0|—|1.10.2", "1.9.0|1.10.2|1.21.0|—", "1.21.0|1.10.2|1.9.0|—"},
		{"addresses", "10.0.0.10|10.0.0.3|9.1.1.1", "9.1.1.1|10.0.0.3|10.0.0.10", "10.0.0.10|10.0.0.3|9.1.1.1"},
		{"numbers and blanks", "9|—|1,200|10||-1", "-1|9|10|1,200|—|", "1,200|10|9|-1|—|"},
		{"numbers and words", "9|unknown|80%|10", "9|10|80%|unknown", "unknown|80%|10|9"},
		{"decimals", "1.5|1.25|0.3", "0.3|1.25|1.5", "1.5|1.25|0.3"},
		{"names", "web-10|Web-2|db", "db|Web-2|web-10", "web-10|Web-2|db"},
		{"times", "2026-12-01T10:00:00Z||2026-02-01T10:00:00Z", "2026-02-01T10:00:00Z|2026-12-01T10:00:00Z|", "2026-12-01T10:00:00Z|2026-02-01T10:00:00Z|"},
	} {
		in, _ := json.Marshal(strings.Split(c.in, "|"))
		script := `const cells = ` + string(in) + `;
const state = { sortCol: 0, sortDir: 1 };
let rows = cells.map(textContent => ({ cells: [{ textContent, dataset: {} }] }));
const table = { tBodies: [{ appendChild: r => { rows = rows.filter(x => x !== r).concat(r); } }] };
const cellsOf = row => row.cells, dataRows = () => [...rows], look = () => rows.map(r => r.cells[0].textContent).join("|");
` + src[from:to] + `
applySort(); const up = look(); state.sortDir = -1; applySort();
console.log(JSON.stringify([up, look()]));`
		raw, err := exec.Command(node, "-e", script).CombinedOutput()
		if err != nil {
			t.Fatalf("%v\n%s", err, raw)
		}
		var got [2]string
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatalf("%v: %s", err, raw)
		}
		if got[0] != c.up || got[1] != c.down {
			t.Errorf("%s: up %q, down %q\nwant %q, %q", c.name, got[0], got[1], c.up, c.down)
		}
	}
}
