package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// callHandler runs a handler as an administrator and decodes a successful answer.
func callHandler(t *testing.T, h http.HandlerFunc, method, id, body string, out any) (int, string) {
	t.Helper()
	r := httptest.NewRequest(method, "/", strings.NewReader(body))
	if id != "" {
		r.SetPathValue("id", id)
	}
	r = r.WithContext(auth.WithUser(r.Context(), &store.User{ID: "usr-admin", Username: "admin", IsAdmin: true, Active: true}))
	w := httptest.NewRecorder()
	h(w, r)
	if w.Code == 200 && out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			t.Fatal(err)
		}
	}
	return w.Code, w.Body.String()
}

func TestUpdatingAMessageKeepsWhatIsLeftOut(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	var m store.EUNMessage
	if code, body := callHandler(t, s.handleUpsertEUN, "POST", "", `{"name":"reboot","title":"Restart","kind":"restart","body":"please",
		"allow_postpone":true,"postpone_minutes":[60,240],"deadline_at":"2099-01-02T03:04:05Z","gentle_minutes":0,
		"buttons":[{"label":"Restart","action":"restart_now","primary":true},{"label":"Later","action":"postponed","minutes":60}]}`, &m); code != 200 {
		t.Fatal(code, body)
	}
	t.Cleanup(func() { _ = f.st.DeleteEUNMessage(context.Background(), m.ID) })
	if m.GentleMinutes != 0 {
		t.Errorf("no gentle warning was saved as %d minutes", m.GentleMinutes)
	}
	var got store.EUNMessage
	if code, body := callHandler(t, s.handleUpsertEUN, "PUT", m.ID, `{"name":"September reboot"}`, &got); code != 200 {
		t.Fatal(code, body)
	}
	if got.Name != "September reboot" || got.Kind != "restart" || got.Title != "Restart" || got.Body != "please" || !got.AllowPostpone ||
		len(got.PostponeMinutes) != 2 || len(got.Buttons) != 2 || got.DeadlineAt == nil {
		t.Errorf("after a new name: %+v", got)
	}
	got = store.EUNMessage{}
	// Named, a field is taken as it is, empty or not.
	if code, body := callHandler(t, s.handleUpsertEUN, "PUT", m.ID, `{"deadline_at":null,"postpone_minutes":[],"buttons":[{"label":"OK","action":"acknowledged"}]}`, &got); code != 200 {
		t.Fatal(code, body)
	}
	if got.DeadlineAt != nil || len(got.PostponeMinutes) != 0 || len(got.Buttons) != 1 || got.Buttons[0] != (proto.EUNButton{Label: "OK", Action: "acknowledged"}) {
		t.Errorf("after emptying: %+v", got)
	}
	if code, _ := callHandler(t, s.handleUpsertEUN, "PUT", m.ID, `{"title":" "}`, nil); code != 400 {
		t.Errorf("an empty title: %d", code)
	}
	if code, _ := callHandler(t, s.handleUpsertEUN, "PUT", m.ID, `[`, nil); code != 400 {
		t.Errorf("no JSON: %d", code)
	}
}

func TestUpdatingASurveyKeepsWhatIsLeftOut(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	var sv, got store.Survey
	if code, body := callHandler(t, s.handleUpsertSurvey, "POST", "", `{"name":"mood","title":"How is it?","intro":"short","anonymous":true,
		"deadline_at":"2099-01-02T03:04:05Z","questions":[{"kind":"rating","text":"Happy?"}]}`, &sv); code != 200 {
		t.Fatal(code, body)
	}
	t.Cleanup(func() { _ = f.st.DeleteSurvey(context.Background(), sv.ID) })
	if code, body := callHandler(t, s.handleUpsertSurvey, "PUT", sv.ID, `{"title":"How was it?"}`, &got); code != 200 {
		t.Fatal(code, body)
	}
	if got.Title != "How was it?" || got.Name != "mood" || got.Intro != "short" || !got.Anonymous || got.DeadlineAt == nil ||
		len(got.Questions) != 1 || got.Questions[0].ID != sv.Questions[0].ID {
		t.Errorf("after a new title: %+v", got)
	}
}

func TestAMessagePastItsDeadlineIsNotSent(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	var m store.EUNMessage
	past := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	if code, body := callHandler(t, s.handleUpsertEUN, "POST", "", `{"name":"late","title":"Tonight","deadline_at":"`+past+`"}`, &m); code != 200 {
		t.Fatal(code, body)
	}
	t.Cleanup(func() { _ = f.st.DeleteEUNMessage(context.Background(), m.ID) })
	if code, body := callHandler(t, s.handleSendEUN, "POST", m.ID, `{"agent_ids":["`+f.ids[0]+`"]}`, nil); code != 409 || !strings.Contains(body, "deadline has passed") {
		t.Errorf("%d %s", code, body)
	}
}

// Silence is not an answer, and not a patch run that failed either.
func TestAnUnansweredMessageEndsAsExpired(t *testing.T) {
	s, ids := sensorIngestFixture(t, 1)
	cons, err := s.consumeActionResults(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer cons.Stop()
	failures := func() int {
		t.Helper()
		var n int
		if err := testConn(t).QueryRow(t.Context(), `SELECT count(*) FROM notifications WHERE title = 'Patch run failed on an endpoint'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := failures()
	want := map[string]string{"end_user_notification": "expired", "survey": "expired", "software_install": "succeeded"}
	for kind := range want {
		id := ids[0] + "-" + kind
		if err := s.store.StartAgentAction(t.Context(), store.AgentAction{ID: id, RunID: "run-" + id, AgentID: ids[0], Kind: kind, Summary: "x", RequestedBy: "test"}); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(proto.AgentActionResult{AgentID: ids[0], RunID: "run-" + id, ActionID: id, Kind: kind, OK: true, Status: proto.PromptExpired, Detail: "not answered before its deadline"})
		if _, err := s.js.Publish(t.Context(), bnats.AgentActionResult(ids[0]), b); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]string{}
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end) && len(got) < len(want); time.Sleep(50 * time.Millisecond) {
		list, err := s.store.ListAgentActions(t.Context(), ids[0], 10)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range list {
			if a.FinishedAt != nil {
				got[a.Kind] = a.Status
			}
		}
	}
	for kind, status := range want {
		if got[kind] != status {
			t.Errorf("%s ended as %q, want %s", kind, got[kind], status)
		}
	}
	if n := failures(); n != before {
		t.Errorf("%d failed patch runs were announced", n-before)
	}
}
