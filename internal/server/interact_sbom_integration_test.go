package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/groups"
	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// A question about software components: which versions are where, a
// condition on the same component, and "never scanned" told apart from
// "scanned and has none". A computer group refuses the same rule.
func TestQuestionOnSoftwareComponents(t *testing.T) {
	f := newReplacementFixture(t)
	ctx := context.Background()
	lib := "lib" + strings.ReplaceAll(idgen.New(""), "-", "")[:12]
	at := time.Now()
	scan := func(agent string, rows ...store.SBOMComponentRow) {
		t.Helper()
		if err := f.st.ReplaceAgentSBOM(ctx, store.SBOMScan{AgentID: agent, ScannedAt: at, StreamAt: at}, rows); err != nil {
			t.Fatal(err)
		}
	}
	comp := func(name, version, path string) store.SBOMComponentRow {
		return store.SBOMComponentRow{Ecosystem: "Maven", Name: name, Version: version, License: "Apache-2.0", Path: path, Kind: "library"}
	}
	a, b, never := f.ids[0], f.ids[1], f.ids[2]
	scan(a, comp(lib, "2.14.1", "/opt/a"), comp(lib, "2.14.1", "/opt/b"), comp(lib+"-other", "9.9", "/opt/a"))
	scan(b, comp(lib, "2.17.0", "/opt/a"))

	admin := &store.User{ID: f.author.ID, Username: f.author.Username, IsAdmin: true}
	ask := func(req questionRequest) questionResult {
		t.Helper()
		body, _ := json.Marshal(req)
		rec := serveGated(f.s, "POST /api/interact/ask", "POST", "/", string(body), admin, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", body, rec.Code, rec.Body)
		}
		var out questionResult
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	who := func(r questionResult, value string) []string {
		for _, row := range r.Rows {
			if row.Values[0] == value {
				return row.AgentIDs
			}
		}
		return nil
	}

	r := ask(questionRequest{Get: []string{"sbom.version", "sbom.name[equals " + lib + "]"}})
	if len(r.Rows) != 2 || !slices.Equal(who(r, "2.14.1"), []string{a}) || !slices.Equal(who(r, "2.17.0"), []string{b}) {
		t.Fatalf("versions of one component: %+v", r.Rows)
	}
	same, _ := json.Marshal([]groups.Rule{{Field: "sbom.name", Op: "equals", Value: lib}, {Field: "sbom.version", Op: "equals", Value: "9.9"}})
	r = ask(questionRequest{Get: []string{"agent_id"}, MatchAll: true, Where: []groups.Rule{{Field: "sbom._row", Op: "same_row", Value: string(same)}}})
	if r.Matched != 0 {
		t.Fatalf("name and version of two different components matched as one: %+v", r.Rows)
	}
	r = ask(questionRequest{Get: []string{"sbom.count"}})
	if !slices.Contains(who(r, "2"), a) || !slices.Contains(who(r, "1"), b) || !slices.Contains(who(r, noResult), never) {
		t.Fatalf("counts: %+v", r.Rows)
	}

	group := `{"name":"` + lib + `","kind":"dynamic","rules":[{"field":"sbom.name","op":"equals","value":"` + lib + `"}]}`
	if rec := serveGated(f.s, "POST /api/groups", "POST", "/", group, admin, nil); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "only be used in a question") {
		t.Fatalf("a computer group with a component rule: %d %s", rec.Code, rec.Body)
	}

	// The report source: one row per component version, however many places.
	rows, err := f.s.sectionRows(ctx, reportSection{Source: "components", FilterColumn: "name", FilterValue: lib})
	if err != nil || len(rows) != 3 {
		t.Fatalf("components: %v %v", rows, err)
	}
	for _, row := range rows {
		if row["name"] == lib && row["version"] == "2.14.1" && (row["endpoints"] != 1 || row["places"] != 2) {
			t.Errorf("row = %v", row)
		}
	}
	// And a saved question on components feeds a report as it does Interact.
	saved, err := f.st.UpsertSavedQuestion(ctx, store.SavedQuestion{ID: idgen.New("sq-"), Name: lib, Get: []string{"sbom.version", "sbom.name[equals " + lib + "]"}, CreatedBy: "test"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteSavedQuestion(context.Background(), saved.ID) })
	if rows, err = f.s.sectionRows(ctx, reportSection{Source: "question", SavedQuestionID: saved.ID}); err != nil || len(rows) != 2 {
		t.Fatalf("saved question: %v %v", rows, err)
	}
}
