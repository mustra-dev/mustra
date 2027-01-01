package server

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// A date column arrives as midnight UTC, which in New York is the evening
// before. A moment is still shown in the reader's own time zone.
func TestDaysAreNotShifted(t *testing.T) {
	app := staticPart(t, "app.js", "function fmtTime(iso)", "function formatOn") + staticPart(t, "app.js", "function formatOn", "// fmtAgo says")
	exceptions := staticPart(t, "compliance.html", "  const lastDay =", "\n")
	spark := staticPart(t, "software.html", "function sparkline", "async function openProduct")
	for _, zone := range []string{"America/Los_Angeles", "UTC", "Asia/Tokyo"} {
		t.Run(zone, func(t *testing.T) {
			runPageScript(t, `process.env.TZ = "`+zone+`"; process.env.LC_ALL = "en-US";
const useServerClock = () => false, zoneLabel = () => "", sx = () => "";
`+app+exceptions+spark+`
const year = d => d.replace(/^.*?(\d+), (\d{4})$/, "$2-$1");
Date.now = () => Date.parse("2026-03-10T03:00:00Z");
done([year(fmtDay("2026-03-05")), year(fmtDay("2026-03-05T00:00:00Z")), fmtDay(""), fmtDay(undefined), fmtDay("nonsense"),
  fmtDay("2026-03-05T12:34:56Z") === fmtDate("2026-03-05T12:34:56Z"), year(lastDay("2026-03-06T00:00:00Z")),
  sparkline([], 7).includes("<span>" + fmtDay("2026-03-04") + "</span>")]);`,
				`["2026-5", "2026-5", "—", "—", "—", true, "2026-5", true]`)
		})
	}
	for file, re := range map[string]string{
		"threats.html":  `fmtDate\([a-z]+\.(date_added|due_date)\)`,
		"software.html": `fmtDate\([a-z]+\.(last_used|first_seen)\)`,
	} {
		b, err := staticFS.ReadFile("static/" + file)
		if err != nil {
			t.Fatal(err)
		}
		if m := regexp.MustCompile(re).Find(b); m != nil {
			t.Errorf("%s: %s shows a day in the reader's time zone", file, m)
		}
	}
}

// Column filters see the rows of the page. Over a capped list they say so.
func TestColumnFiltersOfACappedListSaySo(t *testing.T) {
	runPageScript(t, `
const row = text => ({ cells: [{ textContent: text }], style: {} }), rows = [row("web"), row("db")];
const state = { filters: {}, hidden: [] }, cellsOf = r => r.cells, dataRows = () => rows, table = { dispatchEvent() {} }, cappedNote = { hidden: true };
let capped = false;
`+staticPart(t, "app.js", "  function applyFilter()", "  // --- sort ---")+`
const out = [], go = (c, f) => { capped = c; state.filters = f; applyFilter(); out.push(cappedNote.hidden); };
go(false, {}); go(false, { 0: "w" }); go(true, {}); go(true, { 0: "w" }); out.push(cappedNote.textContent, rows.map(r => r.style.display));
done(out);`, `[true, true, true, false, "Column filters search only the 2 rows listed here, not the whole list.", ["", "none"]]`)
	for file, want := range map[string]string{
		"integrity.html":  `dt.refresh((meta.matching || 0) > changes.length)`,
		"hunt.html":       `dt.refresh(findingCounts.total > findings.length)`,
		"endpoint.html":   `dt.refresh(total > actions.length)`,
		"compliance.html": `dt.refresh(shown.length > RESULTS_LISTED)`,
	} {
		if b, err := staticFS.ReadFile("static/" + file); err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s: the table does not know that its list is capped (%v)", file, err)
		}
	}
}

func TestActivityTabSaysWhatItLeavesOut(t *testing.T) {
	runPageScript(t, `
const agentId = "a", fmtAgo = String, sx = () => "", marks = [], initDataTable = () => ({ refresh: c => marks.push(c) });
const el = { querySelector: () => ({}) }, action = { kind: "patch_apply", summary: "s", status: "succeeded", started_at: "2026-01-01T00:00:00Z" };
let body; global.fetch = async () => answer(200, body);
`+staticPart(t, "endpoint.html", "async function renderActivity", "async function renderHardware")+`
(async () => { const out = [];
  for (body of [{ actions: Array(100).fill(action), total: 137 }, { actions: [action], total: 1 }, { actions: [action] }]) {
    await renderActivity(el); out.push((el.innerHTML.match(/The newest[^<]*/) || [""])[0]); }
  done([out, marks]); })();`, `[["The newest 100 of 137 actions are listed.", "", ""], [true, false, false]]`)
}

func TestComplianceResultsSayHowManyAreListed(t *testing.T) {
	runPageScript(t, staticPart(t, "compliance.html", "const RESULTS_LISTED", "function renderResults")+`
done([resultsShown(12, 40, true), resultsShown(500, 500, false), resultsShown(3000, 9000, true), resultsShown(9000, 9000, false)]);`,
		`["12 shown of 40", "500 shown of 500", "the first 500 of 3000 failing shown, 9000 in all", "the first 500 of 9000 shown, 9000 in all"]`)
}

// Remove covers endpoints on an older version too, and what an operation
// leaves out is only "already there" for Install.
func TestDeployDrawerCounts(t *testing.T) {
	runPageScript(t, staticPart(t, "software.html", "const removableCount", "function renderDrawer")+`
done([removableCount({ installed: 2, update_eligible: 3, install_eligible: 9 }), removableCount({ update_eligible: 1 }), removableCount({}),
  hiddenText("install", 2), hiddenText("update", 2), hiddenText("remove", 2)]);`,
		`[5, 1, 0, "2 already there", "2 up to date or not installed", "2 not installed"]`)
	if !strings.Contains(staticPart(t, "software.html", "function renderDrawer", "function closeDrawer"), "Remove (${escapeHtml(removableCount(counts))} installed)") {
		t.Error("the Remove label does not count what Remove covers")
	}
}

// "5h ago" sorts after "12 min ago" and before "2d ago" only by its time. In
// a sortable table such a cell carries the time to sort by.
func TestTimeCellsOfSortableTablesSortByTime(t *testing.T) {
	cell := regexp.MustCompile(`<td>\$\{[^\n<]*fmtAgo\(([a-z]+)\.\w+\)`)
	// The row variables of the sortable tables of each page.
	for file, vars := range map[string]string{
		"reveal.html": "m", "sensors.html": "c", "patches.html": "sr", "hunt.html": "q", "certificates.html": "e", "provisioning.html": "i",
	} {
		b, err := fs.ReadFile(staticFS, "static/"+file)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range cell.FindAllSubmatch(b, -1) {
			if strings.Contains(vars, string(m[1])) {
				t.Errorf("%s: %s has no data-sort", file, m[0])
			}
		}
	}
	if m := cell.FindString(staticPart(t, "hunt.html", "function renderFindings()", `document.getElementById("hunt-run")`)); m != "" {
		t.Errorf("hunt.html: %s has no data-sort", m)
	}
}

func TestEnforceResultsSayHowManyAreDrawn(t *testing.T) {
	runPageScript(t, staticPart(t, "enforce.html", "const RESULTS_DRAWN", "function renderResults")+`
done([resultsDrawn(12, 40), resultsDrawn(1000, 1000), resultsDrawn(3000, 45000)]);`,
		`["12 of 40", "1000 of 1000", "the first 1000 of 3000 shown, 45000 in all"]`)
}
