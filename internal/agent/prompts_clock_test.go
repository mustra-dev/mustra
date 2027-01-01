package agent

import (
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/proto"
)

// A message counts its time from when it was sent, whatever the endpoint's
// clock says.
func TestPromptDeadlineOnAWrongClock(t *testing.T) {
	for name, off := range map[string]time.Duration{"right": 0, "ahead": 5 * time.Hour, "behind": -5 * time.Hour} {
		a := &Agent{logger: slog.New(slog.DiscardHandler)}
		a.tray.mark() // no native toast from a test
		sent := time.Now().Add(-off)
		deadline := sent.Add(time.Hour)
		a.handleCommand(t.Context(), command(t, proto.AgentCommand{Cmd: "notify_user", SentAt: sent, Notify: &proto.EndUserNotification{ID: "n", Kind: proto.EUNKindNotice, Title: "Moving desks", Deadline: &deadline}}), nil)
		a.handleCommand(t.Context(), command(t, proto.AgentCommand{Cmd: "ask_user", SentAt: sent, Survey: &proto.SurveyPrompt{ID: "s", Title: "How is it?", Deadline: &deadline}}), nil)
		m, s := a.notification.visible(), a.survey.visible()
		if m == nil || s == nil {
			t.Errorf("%s: shown: message %v, survey %v", name, m != nil, s != nil)
			continue
		}
		for _, d := range []*time.Time{m.Deadline, s.Deadline} {
			if left := time.Until(*d); left < 59*time.Minute || left > 61*time.Minute {
				t.Errorf("%s: %v left of an hour", name, left)
			}
		}
	}
	at := time.Now()
	if got := localDeadline(&at, time.Time{}, at.Add(time.Hour)); got != &at {
		t.Error("a deadline from an older server was moved")
	}
}

func command(t *testing.T, cmd proto.AgentCommand) []byte {
	t.Helper()
	raw, err := json.Marshal(cmd)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
