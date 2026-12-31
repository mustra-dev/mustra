package agent

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	gonats "github.com/nats-io/nats.go"

	"github.com/mustra-dev/mustra/internal/proto"
)

// promptAgent never connects, so what it reports stays in its outbox.
func promptAgent(t *testing.T, path string) (a *Agent, reported func() string) {
	t.Helper()
	a, _ = restartedAgent(t, path, time.Time{})
	a.agentID = "agt-test"
	a.pub = newDurablePublisher(&gonats.Conn{}, nil, a.store, slog.New(slog.DiscardHandler))
	return a, func() string {
		t.Helper()
		batch, err := a.store.PeekBatch(20)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range batch {
			var res proto.AgentActionResult
			if json.Unmarshal(e.Msg.Payload, &res) == nil {
				if !res.OK {
					t.Errorf("reported as a failure: %+v", res)
				}
				out = append(out, res.ActionID+" "+res.Kind+" "+res.Status)
			}
		}
		return strings.Join(out, ", ")
	}
}

func TestPromptsPastTheirDeadlineAreReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "agent.db")
	a, _ := promptAgent(t, path)
	a.tray.mark() // no native toast from a test
	soon := time.Now().Add(time.Hour)
	a.showNotification(t.Context(), &proto.EndUserNotification{ID: "n", Kind: "notice", Title: "T", RunID: "r", ActionID: "act-n", Deadline: &soon})
	a.showSurvey(t.Context(), &proto.SurveyPrompt{ID: "s", Title: "S", RunID: "r", ActionID: "act-s", Deadline: &soon})
	_ = a.store.Close()

	// The deadline may pass while the endpoint is off.
	b, reported := promptAgent(t, path)
	b.checkPrompts(t.Context(), soon.Add(-time.Minute))
	if got := reported(); got != "" {
		t.Errorf("before the deadline: %s", got)
	}
	b.checkPrompts(t.Context(), soon.Add(time.Minute))
	b.checkPrompts(t.Context(), soon.Add(2*time.Minute))
	if got := reported(); got != "act-n end_user_notification expired, act-s survey expired" {
		t.Errorf("after the deadline: %s", got)
	}
	if ids := b.openPromptActions(nil); len(ids) != 0 {
		t.Errorf("still open: %v", ids)
	}
	if raw, err := b.store.LoadPrompts(); err != nil || strings.Contains(string(raw), "act-") {
		t.Errorf("kept for the next start: %s (%v)", raw, err)
	}
}

func TestAReplacedPromptIsReported(t *testing.T) {
	a, reported := promptAgent(t, filepath.Join(t.TempDir(), "agent.db"))
	a.tray.mark()
	for _, id := range []string{"act-1", "act-2"} {
		a.showNotification(t.Context(), &proto.EndUserNotification{ID: "n", Kind: "notice", Title: "T", RunID: "r", ActionID: id})
		a.showSurvey(t.Context(), &proto.SurveyPrompt{ID: "s", Title: "S", RunID: "r", ActionID: "s" + id})
	}
	if got := reported(); got != "act-1 end_user_notification expired, sact-1 survey expired" {
		t.Errorf("reported %s", got)
	}
}

// Outside Windows nothing else calls attention to a message whose
// postponement is over.
func TestAPostponedMessageIsShownAgain(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the stubs are for Linux")
	}
	dir := t.TempDir()
	shown := filepath.Join(dir, "shown")
	for name, script := range map[string]string{
		"loginctl": "exit 1", "who": "echo alice tty1", "id": "echo 1000", "sudo": `shift 2; exec "$@"`,
		"notify-send": `echo "$2" >> "$OUT"`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	t.Setenv("OUT", shown)
	t.Setenv("HOST_VAR", dir)
	toasts := func() string { b, _ := os.ReadFile(shown); return string(b) }

	path := filepath.Join(dir, "agent.db")
	a, _ := promptAgent(t, path)
	a.notification.set(&proto.EndUserNotification{ID: "n", Kind: "restart", Title: "Restart", RunID: "r", ActionID: "act", AllowPostpone: true})
	if problem := a.answerNotification(t.Context(), notificationAnswer{ID: "n", Action: "postponed", PostponeMinutes: 60}); problem != "" {
		t.Fatal(problem)
	}
	a.checkPrompts(t.Context(), time.Now().Add(59*time.Minute))
	if got := toasts(); got != "" {
		t.Errorf("shown before the hour was over: %q", got)
	}
	_ = a.store.Close()

	b, _ := promptAgent(t, path)
	b.checkPrompts(t.Context(), time.Now().Add(61*time.Minute))
	b.checkPrompts(t.Context(), time.Now().Add(62*time.Minute))
	if got := toasts(); got != "Restart\n" {
		t.Errorf("shown after the hour: %q, want it once", got)
	}
	if b.notificationForWindow() == nil {
		t.Error("the window does not have it")
	}
}
