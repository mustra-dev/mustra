package server

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// A report or an export sends a saved question's answer out of mustra, so
// whoever may not ask it in Interact may not have it sent either. What is
// already in one stays, unless an export is pointed somewhere else.
func TestReportsAndExportsKeepToTheContentSets(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s, ctx := f.server(), context.Background()
	question := func(get string) string {
		q, err := f.st.UpsertSavedQuestion(ctx, store.SavedQuestion{ID: idgen.New("sq-"), Name: idgen.New("q-"), Get: []string{get}, Where: json.RawMessage(`[]`), MatchAll: true})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteSavedQuestion(ctx, q.ID) })
		return q.ID
	}
	mine, unlisted, sensor := question("hostname"), question("hostname"), question("processes.name")
	who := f.contentPerson()
	set := store.ContentSet{ID: idgen.New("cs-"), Name: idgen.New("set "), CreatedBy: "test",
		Contents: map[string][]string{"questions": {mine, sensor}, "sensors": {"installed_apps"}}}
	if err := f.st.UpsertContentSet(ctx, set); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteContentSet(ctx, set.ID) })
	roles, err := f.st.ListUserRoleIDs(ctx, who.ID)
	if err != nil || len(roles) != 1 {
		t.Fatal(roles, err)
	}
	if err := f.st.SetRoleContentSets(ctx, roles[0], []string{set.ID}); err != nil {
		t.Fatal(err)
	}
	s.invalidateAccess()

	export := func(u *store.User, id, q, target string) (int, string) {
		t.Helper()
		body := `{"name":"` + idgen.New("x-") + `","source":"question","saved_question_id":"` + q + `","destination":"file","target":"` + target + `","enabled":false}`
		method, vals := "POST", []string{}
		if id != "" {
			method, vals = "PUT", []string{"id", id}
		}
		rec := ask(s.handleUpsertExport, u, method, "/api/connect/exports", body, vals...)
		var x store.ExportConfig
		if rec.Code == 200 && json.Unmarshal(rec.Body.Bytes(), &x) == nil && id == "" {
			t.Cleanup(func() { _ = f.st.DeleteExportConfig(ctx, x.ID) })
		}
		return rec.Code, x.ID
	}
	report := func(u *store.User, id, q string) (int, string) {
		t.Helper()
		body := `{"id":"` + id + `","name":"` + idgen.New("r-") + `","sections":[{"title":"t","source":"question","saved_question_id":"` + q + `"}]}`
		rec := ask(s.handleSaveReport, u, "POST", "/api/reports", body)
		var out saveReportResponse
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &out) != nil || out.Report == nil {
			return rec.Code, ""
		}
		t.Cleanup(func() { _ = f.st.DeleteReport(ctx, out.Report.ID) })
		return rec.Code, out.Report.ID
	}

	for name, c := range map[string]struct {
		q    string
		code int
	}{"allowed": {mine, 200}, "question outside the sets": {unlisted, 403}, "sensor outside the sets": {sensor, 403}} {
		if code, _ := export(who, "", c.q, "a/"); code != c.code {
			t.Errorf("export, %s: %d, want %d", name, code, c.code)
		}
		if code, _ := report(who, "", c.q); code != c.code {
			t.Errorf("report, %s: %d, want %d", name, code, c.code)
		}
	}

	_, theirs := export(f.author, "", unlisted, "a/")
	if code, _ := export(who, theirs, unlisted, "a/"); code != 200 {
		t.Errorf("an export that keeps its question and target: %d", code)
	}
	if code, _ := export(who, theirs, unlisted, "b/"); code != 403 {
		t.Errorf("an export sent somewhere else: %d", code)
	}
	if code, _ := export(who, theirs, sensor, "a/"); code != 403 {
		t.Errorf("an export given another question: %d", code)
	}
	rec := ask(s.handleUpsertExport, who, "POST", "/api/connect/exports", `{"name":"hidden","source":"findings","saved_question_id":"`+unlisted+`","destination":"file","target":"a/","enabled":false}`)
	var hidden store.ExportConfig
	if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &hidden) != nil {
		t.Fatal(rec.Code, rec.Body)
	}
	t.Cleanup(func() { _ = f.st.DeleteExportConfig(ctx, hidden.ID) })
	if code, _ := export(who, hidden.ID, unlisted, "a/"); code != 403 {
		t.Errorf("a question put into an export of another source first: %d", code)
	}
	_, theirReport := report(f.author, "", unlisted)
	if rec := ask(s.handleSaveReport, who, "POST", "/api/reports", `{"id":"`+theirReport+`","name":"sent","sections":[{"title":"t","source":"question","saved_question_id":"`+unlisted+`"}],"destination":"file","target":"b/"}`); rec.Code != 403 {
		t.Errorf("a report sent somewhere else: %d", rec.Code)
	}
	if code, _ := report(who, theirReport, unlisted); code != 200 {
		t.Errorf("a report that keeps its question: %d", code)
	}
	if code, _ := report(who, theirReport, sensor); code != 403 {
		t.Errorf("a report given another question: %d", code)
	}
}
