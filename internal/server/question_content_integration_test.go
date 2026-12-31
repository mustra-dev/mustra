package server

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A panel answers a saved question, so it keeps to the reader's content
// sets as asking the question in Interact does.
func TestPanelsKeepToTheQuestionsContentSetsGrant(t *testing.T) {
	f := newMCPFixture(t)
	question := func(author, get string) string {
		t.Helper()
		q, err := f.st.UpsertSavedQuestion(f.ctx, store.SavedQuestion{ID: idgen.New("sq-"), Name: idgen.New("q-"), Get: []string{get}, CreatedBy: author})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.st.DeleteSavedQuestion(context.Background(), q.ID) })
		return q.ID
	}
	limited := f.scopedUser(f.staticGroup(f.agent), auth.PermFleetRead)
	apps := question("someone", "installed_apps.name")
	processes := question("someone", "processes.name")
	unlisted := question(limited.Username, "installed_apps.name")
	own := question(limited.Username, "hostname")
	dash := idgen.New("db-")

	set := store.ContentSet{ID: idgen.New("cs-"), Name: idgen.New("set-"), Contents: map[string][]string{
		"sensors": {"installed_apps"}, "questions": {apps, processes, own}, "dashboards": {dash}}}
	if err := f.st.UpsertContentSet(f.ctx, set); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM content_sets WHERE id = $1`, set.ID) })
	roles, err := f.st.ListUserRoleIDs(f.ctx, limited.ID)
	if err != nil || len(roles) != 1 {
		t.Fatal(roles, err)
	}
	if err := f.st.SetRoleContentSets(f.ctx, roles[0], []string{set.ID}); err != nil {
		t.Fatal(err)
	}
	f.s.invalidateAccess()

	panel := func(q string) string {
		return `{"title":"p","source":"question","saved_question_id":"` + q + `","chart":"table"}`
	}
	if err := f.st.UpsertDashboard(f.ctx, store.Dashboard{ID: dash, Name: dash, CreatedBy: limited.Username, Panels: json.RawMessage(`[` + panel(unlisted) + `]`)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.st.DeleteDashboard(context.Background(), dash) })

	admin := &store.User{ID: idgen.New("usr-"), Username: "admin", IsAdmin: true, Active: true}
	want := func(what string, u *store.User, method, path, body string, code int) {
		t.Helper()
		r := httptest.NewRequestWithContext(auth.WithUser(f.ctx, u), method, path, strings.NewReader(body))
		w := httptest.NewRecorder()
		f.s.routeLog.ServeMux.ServeHTTP(w, r)
		if w.Code != code {
			t.Errorf("%s: %d %.200s, want %d", what, w.Code, w.Body, code)
		}
	}
	for _, c := range []struct {
		what, id string
		code     int
	}{
		{"a granted question", apps, 200},
		{"one outside the content sets", unlisted, 403},
		{"one that reads a sensor outside them", processes, 403},
	} {
		want("previewing "+c.what, limited, "POST", "/api/dashboards/preview", panel(c.id), c.code)
		want("the columns of "+c.what, limited, "GET", "/api/dashboards/columns?source=question&question="+c.id, "", c.code)
		want("an administrator previewing "+c.what, admin, "POST", "/api/dashboards/preview", panel(c.id), 200)
	}
	// A dashboard keeps the panels it was given, and gains none its editor may not read.
	want("keeping a panel", limited, "PUT", "/api/dashboards/"+dash, `{"name":"d","panels":[`+panel(unlisted)+`]}`, 200)
	want("adding a panel", limited, "PUT", "/api/dashboards/"+dash, `{"name":"d","panels":[`+panel(unlisted)+`,`+panel(processes)+`]}`, 403)
	want("adding a granted panel", limited, "PUT", "/api/dashboards/"+dash, `{"name":"d","panels":[`+panel(apps)+`]}`, 200)
	want("a new dashboard", limited, "POST", "/api/dashboards", `{"name":"d","panels":[`+panel(processes)+`]}`, 403)
	// Nor does rewriting a question that is already on a dashboard.
	want("rewriting one's question", limited, "POST", "/api/interact/saved", `{"id":"`+own+`","name":"q","get":["processes.name"]}`, 403)
	want("rewriting it within the sets", limited, "POST", "/api/interact/saved", `{"id":"`+own+`","name":"q","get":["installed_apps.name"]}`, 200)
	want("a missing question", limited, "GET", "/api/dashboards/columns?source=question&question=sq-gone", "", 400)
}
