package agent

import (
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"slices"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/idgen"
	bnats "github.com/mustra-dev/mustra/internal/nats"
	"github.com/mustra-dev/mustra/internal/proto"
)

// restartedAgent is an agent started again on the same database.
func restartedAgent(t *testing.T, path string, boot time.Time) (*Agent, *proto.EndUserNotification) {
	t.Helper()
	st, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	was := thisProcess
	thisProcess = idgen.New("proc-")
	t.Cleanup(func() { thisProcess = was })
	a := &Agent{store: st, logger: slog.New(slog.DiscardHandler)}
	return a, a.loadPrompts(t.Context(), time.Now(), boot)
}

func TestPromptsSurviveAnAgentRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	a, _ := restartedAgent(t, path, time.Time{})
	a.tray.mark() // no native toast from a test
	a.showNotification(t.Context(), &proto.EndUserNotification{ID: "n", Kind: proto.EUNKindNotice, Title: "Moving desks", RunID: "r", ActionID: "act-n", AllowPostpone: true})
	a.showSurvey(t.Context(), &proto.SurveyPrompt{ID: "s", Title: "How is it?", RunID: "r", ActionID: "act-s"})
	_ = a.store.Close()

	// A reboot does not answer a notice either.
	b, restarted := restartedAgent(t, path, time.Now().Add(time.Minute))
	if restarted != nil {
		t.Errorf("a notice was taken for a restart prompt")
	}
	if m := b.notificationForWindow(); m == nil || m["title"] != "Moving desks" {
		t.Errorf("the message after a restart is %v", m)
	}
	if s := b.surveyForWindow(); s == nil || s["id"] != "s" {
		t.Errorf("the survey after a restart is %v", s)
	}
	if ids := b.openPromptActions(nil); !slices.Equal(ids, []string{"act-n", "act-s"}) {
		t.Errorf("the open actions are %v", ids)
	}

	// A postponement holds over a restart, and what was answered stays gone.
	b.notification.postpone(time.Hour)
	b.survey.clear()
	b.savePrompts()
	_ = b.store.Close()
	c, _ := restartedAgent(t, path, time.Time{})
	if c.notificationForWindow() != nil {
		t.Error("a postponed message is shown again after a restart")
	}
	if ids := c.openPromptActions(nil); !slices.Equal(ids, []string{"act-n"}) {
		t.Errorf("the open actions are %v", ids)
	}
}

func TestPromptsThatNoLongerApplyAreDropped(t *testing.T) {
	old := hostBootID
	t.Cleanup(func() { hostBootID = old })
	hostBootID = func() string { return "" } // as on Windows: the clock decides
	past := time.Now().Add(-time.Minute)
	for name, tc := range map[string]struct {
		msg       proto.EndUserNotification
		boot      time.Time
		restarted bool
		shown     bool
	}{
		"expired":                      {proto.EndUserNotification{Kind: proto.EUNKindNotice, Deadline: &past}, time.Time{}, false, false},
		"restart, after a reboot":      {proto.EndUserNotification{Kind: proto.EUNKindRestart}, time.Now().Add(time.Minute), true, false},
		"restart, agent only":          {proto.EndUserNotification{Kind: proto.EUNKindRestart}, time.Now().Add(-time.Hour), false, true},
		"macOS update, after a reboot": {proto.EndUserNotification{Kind: proto.EUNKindNotice, Buttons: []proto.EUNButton{{Action: actionOpenSoftwareUpdate}}}, time.Now().Add(time.Minute), false, false},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "agent.db")
			a, _ := restartedAgent(t, path, time.Time{})
			tc.msg.ActionID = "act"
			a.notification.set(&tc.msg)
			a.savePrompts()
			_ = a.store.Close()
			b, restarted := restartedAgent(t, path, tc.boot)
			if (restarted != nil) != tc.restarted {
				t.Errorf("restarted = %v", restarted)
			}
			if shown := b.notificationForWindow() != nil; shown != tc.shown {
				t.Errorf("shown = %v, want %v", shown, tc.shown)
			}
			if open := len(b.openPromptActions(restarted)) == 1; open != (tc.shown || tc.restarted || tc.msg.Deadline != nil) { // an expired one is still to be reported
				t.Errorf("open = %v", open)
			}
		})
	}
}

// The boot time follows the clock, so a clock set forward moved it past the
// prompt, which was then reported as answered by a restart.
func TestRestartPromptIsNotAnsweredByAClockChange(t *testing.T) {
	old := hostBootID
	t.Cleanup(func() { hostBootID = old })
	id := "boot-1"
	hostBootID = func() string { return id }
	path := filepath.Join(t.TempDir(), "agent.db")
	a, _ := restartedAgent(t, path, time.Time{})
	a.notification.set(&proto.EndUserNotification{Kind: proto.EUNKindRestart, ActionID: "act"})
	a.savePrompts()
	_ = a.store.Close()

	b, restarted := restartedAgent(t, path, time.Now().Add(time.Hour))
	if restarted != nil || b.notificationForWindow() == nil {
		t.Error("a clock set forward was taken for the restart")
	}
	_ = b.store.Close()

	// And one set back does not hide the restart that did happen.
	id = "boot-2"
	c, restarted := restartedAgent(t, path, time.Now().Add(-time.Hour))
	if restarted == nil || c.notificationForWindow() != nil {
		t.Error("the restart was not noticed")
	}
}

func TestDamagedStoredPromptsAreIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	a, _ := restartedAgent(t, path, time.Time{})
	if err := a.store.SavePrompts([]byte(`{"notification":`)); err != nil {
		t.Fatal(err)
	}
	if m := a.loadPrompts(t.Context(), time.Now(), time.Time{}); m != nil || a.notificationForWindow() != nil {
		t.Error("damaged data became a message")
	}
}

// The whole agent, stopped and started on one database: the server is told
// at registration what can still be answered, and the answer reaches it.
func TestRestartedAgentStillAnswersAMessage(t *testing.T) {
	url := natsServerForTest(t)
	const agentID = "agt-0123456789abcdef0123456789abcdef"
	nc, err := gonats.Connect(url)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	if _, err := bnats.EnsureAgentStream(t.Context(), nc, time.Hour); err != nil {
		t.Fatal(err)
	}
	registered := make(chan proto.RegisterRequest, 10)
	if _, err := nc.Subscribe(bnats.Register(), func(m *gonats.Msg) {
		var req proto.RegisterRequest
		_ = json.Unmarshal(m.Data, &req)
		b, _ := json.Marshal(proto.RegisterResponse{AgentID: agentID})
		_ = m.Respond(b)
		registered <- req
	}); err != nil {
		t.Fatal(err)
	}
	results := make(chan proto.AgentActionResult, 10)
	if _, err := nc.Subscribe(bnats.AgentActionResult(agentID), func(m *gonats.Msg) {
		var res proto.AgentActionResult
		_ = json.Unmarshal(m.Data, &res)
		results <- res
	}); err != nil {
		t.Fatal(err)
	}
	cfg := Config{NATSURL: url, Site: "default", DataDir: filepath.Join(t.TempDir(), "agent.db"),
		HeartbeatInterval: time.Hour, FactsInterval: time.Hour, SensorInterval: time.Hour, Logger: slog.New(slog.DiscardHandler)}
	start := func() (*Agent, proto.RegisterRequest, func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		a := New(cfg)
		a.tray.mark() // no native toast from a test
		done := make(chan error, 1)
		go func() { done <- a.Run(ctx) }()
		select {
		case req := <-registered:
			return a, req, func() { cancel(); <-done }
		case err := <-done:
			cancel()
			t.Fatalf("the agent stopped: %v", err)
		case <-time.After(60 * time.Second):
			cancel()
			t.Fatal("the agent did not register")
		}
		return nil, proto.RegisterRequest{}, nil
	}

	_, first, stop := start()
	if len(first.OpenActions) != 0 {
		t.Errorf("a new agent has open actions: %v", first.OpenActions)
	}
	cmd, _ := json.Marshal(proto.AgentCommand{Cmd: "notify_user", RunID: "run-1", ActionID: "act-1",
		Notify: &proto.EndUserNotification{ID: "n", Kind: proto.EUNKindNotice, Title: "Moving desks"}})
	var sent bool
	for range 100 { // it subscribes to commands after it registers
		if _, err := nc.Request(bnats.Cmd(agentID), cmd, time.Second); err == nil {
			sent = true
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	stop()
	if !sent {
		t.Fatal("the agent did not take the message")
	}

	b, second, stop := start()
	defer stop()
	if !slices.Equal(second.OpenActions, []string{"act-1"}) {
		t.Errorf("after the restart the open actions are %v, want act-1", second.OpenActions)
	}
	if m := b.notificationForWindow(); m == nil || m["title"] != "Moving desks" {
		t.Fatalf("after the restart the window shows %v", m)
	}
	// It answers commands once it can publish.
	for range 100 {
		if _, err := nc.Request(bnats.Cmd(agentID), []byte(`{"cmd":"nothing"}`), time.Second); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if problem := b.answerNotification(t.Context(), notificationAnswer{Action: "acknowledged"}); problem != "" {
		t.Fatal(problem)
	}
	select {
	case res := <-results:
		if res.ActionID != "act-1" || !res.OK || res.Detail != "acknowledged" {
			t.Errorf("the server was told %+v", res)
		}
	case <-time.After(30 * time.Second):
		t.Error("the answer did not reach the server")
	}
}

// A new message replaces the one on screen. A click that was meant for the
// old one must not answer the new one, which nobody has seen: "Got it" would
// make a restart prompt go away, and "Restart now" would restart for it.
func TestAnAnswerCountsOnlyForTheMessageItWasGivenTo(t *testing.T) {
	a, _ := restartedAgent(t, filepath.Join(t.TempDir(), "agent.db"), time.Time{})
	a.tray.mark() // no native toast from a test
	a.showNotification(t.Context(), &proto.EndUserNotification{ID: "old", Kind: proto.EUNKindNotice, Title: "Moving desks"})
	a.showNotification(t.Context(), &proto.EndUserNotification{ID: "new", Kind: proto.EUNKindRestart, Title: "Restart", AllowPostpone: true})
	a.showSurvey(t.Context(), &proto.SurveyPrompt{ID: "old", Title: "How was it?"})
	a.showSurvey(t.Context(), &proto.SurveyPrompt{ID: "new", Title: "And now?"})

	// Never restart_now here: were the check to fail, it would restart the
	// machine the tests run on.
	answer := func(body string) string {
		t.Helper()
		var ans notificationAnswer
		if err := json.Unmarshal([]byte(body), &ans); err != nil {
			t.Fatal(err)
		}
		return a.answerNotification(t.Context(), ans)
	}
	for _, action := range []string{"acknowledged", "postponed"} {
		if answer(`{"id":"old","action":"`+action+`"}`) == "" {
			t.Errorf("%s for the old message was taken", action)
		}
	}
	if a.answerSurvey(t.Context(), proto.SurveyAnswers{SurveyID: "old", Declined: true}) == "" {
		t.Error("the answer to the old survey was taken")
	}
	if m, s := a.notificationForWindow(), a.surveyForWindow(); m == nil || m["id"] != "new" || s == nil || s["id"] != "new" {
		t.Fatalf("now shown: %v, %v", m, s)
	}
	// The one on screen, and a tray or window from before that does not say
	// which it showed.
	if p := answer(`{"id":"new","action":"postponed","postpone_minutes":5}`); p != "" {
		t.Error(p)
	}
	if p := answer(`{"action":"acknowledged"}`); p != "" {
		t.Error(p)
	}
	if p := a.answerSurvey(t.Context(), proto.SurveyAnswers{Declined: true}); p != "" {
		t.Error(p)
	}
}
