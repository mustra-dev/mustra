package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

func surveyDetail(t *testing.T, s *Server, id string) surveyDetailResponse {
	t.Helper()
	w := callSave(s.handleSurveyDetail, "GET", "/api/surveys/"+id, id, "")
	var out surveyDetailResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("survey detail: %d %v: %s", w.Code, err, w.Body.String())
	}
	return out
}

// The broker delivers a report again when its acknowledgement is lost. The
// same answers must not count twice, nor for an anonymous survey, whose
// responses name nobody to compare.
func TestSurveyAnswersDeliveredTwiceCountOnce(t *testing.T) {
	s, st := saveRouteServer(t)
	ctx := context.Background()
	for _, anonymous := range []bool{false, true} {
		sv := ratingSurvey()
		sv.ID, sv.Anonymous = newID("svy-"), anonymous
		if _, err := st.UpsertSurvey(ctx, sv); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteSurvey(context.Background(), sv.ID) })
		answer := func(agentID string, open bool, times int) {
			t.Helper()
			res := proto.AgentActionResult{AgentID: agentID, ActionID: newID("act-"), RunID: "run-1", Status: "succeeded",
				Survey: &proto.SurveyAnswers{SurveyID: sv.ID, User: "alice", Answers: []proto.SurveyAnswer{rating("q1", 4)}}}
			if open {
				if err := st.StartAgentAction(ctx, store.AgentAction{ID: res.ActionID, AgentID: agentID, Kind: "survey"}); err != nil {
					t.Fatal(err)
				}
			}
			for range times {
				if err := s.recordSurveyAnswers(ctx, res); err != nil {
					t.Fatal(err)
				}
			}
		}
		agents := []string{newID("agt-svy-"), newID("agt-svy-")}
		for _, id := range agents {
			if err := st.UpsertOnRegister(ctx, id, proto.AgentInfo{Hostname: id, OS: "linux"}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), id) })
		}
		answer(agents[0], true, 3)
		answer(agents[1], true, 1)
		if got := surveyDetail(t, s, sv.ID); got.Summary.Counts.Answered != 2 {
			t.Errorf("anonymous %v: %d answers of two endpoints", anonymous, got.Summary.Counts.Answered)
		}
		// Asked again, the same endpoint answers again.
		answer(agents[0], true, 1)
		// Answers whose prompt the retention has removed are kept.
		answer(agents[1], false, 1)
		if got := surveyDetail(t, s, sv.ID); got.Summary.Counts.Answered != 4 {
			t.Errorf("anonymous %v: %d answers, want 4", anonymous, got.Summary.Counts.Answered)
		}
	}
}

func TestSurveyScoreReadsEveryAnswer(t *testing.T) {
	s, st := saveRouteServer(t)
	ctx := context.Background()
	sv := ratingSurvey()
	sv.ID = newID("svy-")
	if _, err := st.UpsertSurvey(ctx, sv); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteSurvey(context.Background(), sv.ID) })
	db, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	// The oldest 1,000 gave 5 of 5, the newest 2,000 gave 1.
	if _, err := db.Exec(ctx, `INSERT INTO survey_responses (id, survey_id, answers, submitted_at)
SELECT $1 || '-' || n, $1, jsonb_build_array(jsonb_build_object('question_id', 'q1', 'rating', CASE WHEN n <= 1000 THEN 5 ELSE 1 END)),
       now() - make_interval(secs => 4000 - n) FROM generate_series(1, 3000) n`, sv.ID); err != nil {
		t.Fatal(err)
	}
	got := surveyDetail(t, s, sv.ID)
	if got.Summary.Scored != 3000 || got.Summary.Sentiment == nil || *got.Summary.Sentiment == 0 {
		t.Errorf("scored %d of 3000 answers, sentiment %v", got.Summary.Scored, got.Summary.Sentiment)
	}
	if len(got.Responses) != 2000 {
		t.Errorf("listed %d responses, want the newest 2000", len(got.Responses))
	}
}

func TestTriageResendKeepsWhatSomebodyEdited(t *testing.T) {
	h := newTriageHarness(t)
	op := h.user(auth.PermAlertsTriage, auth.PermFleetRead)
	ref := sysID()
	send := func(title, description string) store.TriageItem {
		t.Helper()
		var out triageItemResponse
		body, _ := json.Marshal(map[string]string{"source": "servicenow", "external_ref": ref, "title": title, "description": description})
		if code := h.call(h.s.handleCreateTriage, op, "POST", "/api/triage/items", string(body), nil, &out); code >= 300 {
			t.Fatalf("send: %d", code)
		}
		return out.Item
	}
	edit := func(id, body string) {
		t.Helper()
		if code := h.call(h.s.handleUpdateTriage, op, "PATCH", "/api/triage/items/"+id, body, map[string]string{"id": id}, nil); code >= 300 {
			t.Fatalf("edit: %d", code)
		}
	}
	it := send("printer", "first")
	edit(it.ID, `{"title":"Printer on floor 2 offline"}`)
	if got := send("printer!", "second"); got.ID != it.ID || got.Title != "Printer on floor 2 offline" || got.Description != "second" {
		t.Errorf("after editing the title: %q, %q", got.Title, got.Description)
	}
	edit(it.ID, `{"description":"Paper tray"}`)
	if got := send("printer!!", "third"); got.Title != "Printer on floor 2 offline" || got.Description != "Paper tray" {
		t.Errorf("after editing both: %q, %q", got.Title, got.Description)
	}
}

// Two clusters, each with a node "pve" and a guest 100.
func TestBackupAlertsOfTwoClustersStayApart(t *testing.T) {
	s, st := saveRouteServer(t)
	ctx := context.Background()
	tag := strings.ToLower(newID("x"))
	for i, last := range []time.Time{time.Now().Add(-2 * time.Hour), time.Now().Add(-2000 * time.Hour)} {
		id := newID("agt-pve-")
		if err := st.UpsertOnRegister(ctx, id, proto.AgentInfo{Hostname: id, OS: "linux"}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.DeleteAgent(context.Background(), id) })
		data, _ := json.Marshal([]proto.BackupGuest{{VMID: 100, Name: []string{"good-", "late-"}[i] + tag, Type: "qemu", Node: "pve-" + tag, Covered: true,
			LastBackup: last.UTC().Format(time.RFC3339)}})
		if err := st.UpsertSensorData(ctx, id, string(proto.SensorBackups), time.Now(), data); err != nil {
			t.Fatal(err)
		}
	}
	open := func() (n int) {
		alerts, err := st.BackupAlerts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for k := range alerts {
			if strings.Contains(k, tag) {
				n++
			}
		}
		return n
	}
	for pass := 1; pass <= 2; pass++ {
		s.checkBackups(ctx)
		if n := open(); n != 1 {
			t.Fatalf("pass %d: %d open alerts, want the overdue guest's", pass, n)
		}
	}
	db, err := pgx.Connect(ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	var overdue, recovered int
	if err := db.QueryRow(ctx, `SELECT count(*) FILTER (WHERE title LIKE 'Backup overdue%'), count(*) FILTER (WHERE title LIKE 'Backup recovered%')
FROM notifications WHERE title LIKE '%' || $1`, tag).Scan(&overdue, &recovered); err != nil {
		t.Fatal(err)
	}
	if overdue != 1 || recovered != 0 {
		t.Errorf("%d overdue and %d recovered notifications, want 1 and 0", overdue, recovered)
	}
}

func TestSavingAnIdentityProviderKeepsWhatIsLeftOut(t *testing.T) {
	f := newMCPFixture(t)
	admin := f.user(auth.PermSettingsManage, auth.PermIdentityManage)
	id := newID("idp-")[:20]
	t.Cleanup(func() { _ = f.st.DeleteOIDCProvider(context.Background(), id) })
	save := func(more string) store.OIDCProviderRow {
		t.Helper()
		body := `{"id":"` + id + `","label":"Example","kind":"generic","issuer_url":"https://issuer.example.com","client_id":"c","redirect_url":"https://console.example.com/cb"` + more + `}`
		method, path := "POST", "/api/admin/oidc-providers"
		if cur, _ := f.st.GetOIDCProvider(f.ctx, id); cur != nil {
			method, path = "PUT", path+"/"+id
		}
		w := saveIDP(f.s, admin, method, path, id, body)
		if w.Code >= 300 {
			t.Fatalf("save: %d %s", w.Code, w.Body.String())
		}
		row, err := f.st.GetOIDCProvider(f.ctx, id)
		if err != nil || row == nil {
			t.Fatalf("provider: %v", err)
		}
		return *row
	}
	if got := save(""); !got.Enabled || got.SortOrder != 0 {
		t.Errorf("new provider: enabled %v, order %d", got.Enabled, got.SortOrder)
	}
	if got := save(`,"enabled":false,"sort_order":3`); got.Enabled || got.SortOrder != 3 {
		t.Errorf("switched off: enabled %v, order %d", got.Enabled, got.SortOrder)
	}
	// What the settings page sends.
	if got := save(""); got.Enabled || got.SortOrder != 3 {
		t.Errorf("an edit switched the provider on or moved it: enabled %v, order %d", got.Enabled, got.SortOrder)
	}
	if got := save(`,"enabled":true,"sort_order":0`); !got.Enabled || got.SortOrder != 0 {
		t.Errorf("switched on: enabled %v, order %d", got.Enabled, got.SortOrder)
	}
	if w := callSaveUser(f.s.handleUpsertOIDCProvider, f.user(auth.PermFleetRead), "POST", "/api/admin/oidc-providers",
		`{"id":"`+id+`","label":"x","kind":"generic","issuer_url":"https://issuer.example.com","client_id":"c","redirect_url":"https://console.example.com/cb"}`); w.Code != http.StatusForbidden {
		t.Errorf("without the permission: %d", w.Code)
	}
}

func TestDeletedSignalsAndSavedQueriesAreAudited(t *testing.T) {
	f := newMCPFixture(t)
	admin := f.user(auth.PermFleetRead, auth.PermDeployManage)
	name := newID("audited-")
	sig := store.Signal{ID: newID("sig-"), Name: name + " signal", Expression: `process.name is "x"`, Objects: []string{"process"}, Severity: "info", CreatedBy: admin.Username}
	if err := f.st.UpsertSignal(f.ctx, sig); err != nil {
		t.Fatal(err)
	}
	del := func(h http.HandlerFunc, id string) int {
		r := httptest.NewRequest("DELETE", "/x", nil)
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		h(w, r.WithContext(auth.WithUser(r.Context(), admin)))
		return w.Code
	}
	if code := del(f.s.handleDeleteSignal, sig.ID); code != http.StatusNoContent {
		t.Fatalf("delete signal: %d", code)
	}
	w := callSaveUser(f.s.handleSaveQuestion, admin, "POST", "/x", `{"name":"`+name+` query","get":["hostname"]}`)
	var q store.SavedQuestion
	if err := json.Unmarshal(w.Body.Bytes(), &q); err != nil || q.ID == "" {
		t.Fatalf("save query: %d %s", w.Code, w.Body.String())
	}
	if code := del(f.s.handleDeleteSavedQuestion, q.ID); code != http.StatusNoContent {
		t.Fatalf("delete query: %d", code)
	}
	for action, target := range map[string]string{"hunt.signal.delete": sig.Name, "interact.question.save": q.Name, "interact.question.delete": q.Name} {
		var n int
		db, err := pgx.Connect(f.ctx, os.Getenv("MUSTRA_TEST_DEPLOY_DSN"))
		if err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE action = $1 AND target = $2 AND actor = $3`, action, target, admin.Username).Scan(&n); err != nil || n != 1 {
			t.Errorf("%s of %q: %d entries, %v", action, target, n, err)
		}
		_ = db.Close(f.ctx)
	}
}
