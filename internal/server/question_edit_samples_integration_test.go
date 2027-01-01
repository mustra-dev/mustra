package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/store"
)

// The panel's line went on from answers to another question.
func TestEditingASavedQuestionRestartsItsPanels(t *testing.T) {
	s, st := saveRouteServer(t)
	body := `{"name":"q","get":["hostname"],"match_all":true,"where":[{"field":"os","op":"equals","value":"linux"}]}`
	qid := idOf(t, callSave(s.handleSaveQuestion, "POST", "/x", "", body))
	db := idgen.New("db-")
	t.Cleanup(func() {
		_ = st.DeleteSavedQuestion(context.Background(), qid)
		_ = st.DeleteDashboard(context.Background(), db)
	})
	panels := `[{"id":"p1","source":"question","saved_question_id":"` + qid + `"},{"id":"p2","source":"endpoints"}]`
	if err := st.UpsertDashboard(t.Context(), store.Dashboard{ID: db, Name: "d", CreatedBy: "somebody-else", Panels: json.RawMessage(panels)}); err != nil {
		t.Fatal(err)
	}
	samples := func(panel string) int {
		out, err := st.ListPanelSamples(t.Context(), db, panel, time.Now().Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return len(out)
	}
	for _, p := range []string{"p1", "p2"} {
		if err := st.RecordPanelSample(t.Context(), db, p, time.Now(), 5, nil); err != nil {
			t.Fatal(err)
		}
	}
	save := func(b string) {
		t.Helper()
		if w := callSave(s.handleSaveQuestion, "POST", "/x", "", withID(t, b, qid)); w.Code != 200 {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	save(strings.Replace(body, `"name":"q"`, `"name":"renamed"`, 1))
	if samples("p1") != 1 {
		t.Error("a new name lost the history")
	}
	save(strings.Replace(body, "linux", "windows", 1))
	if samples("p1") != 0 || samples("p2") != 1 {
		t.Errorf("samples left: %d of the query's panel, %d of the other", samples("p1"), samples("p2"))
	}
}
