package server

import (
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// An endpoint with a wrong clock needs to know when a message was sent to tell
// when its deadline is, also for one a playbook sends.
func TestPlaybookMessageSaysWhenItWasSent(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	before := time.Now().Add(-time.Second)
	if status, detail := f.server().stepNotify(t.Context(), "run-sent", playbookStep{MessageID: f.message()}, store.AgentRecord{AgentID: f.ids[0]}, "somebody"); status != "succeeded" {
		t.Fatalf("%s: %s", status, detail)
	}
	f.broker.mu.Lock()
	defer f.broker.mu.Unlock()
	for _, c := range f.broker.sent[f.ids[0]] {
		if c.Cmd == "notify_user" {
			if c.SentAt.Before(before) || c.SentAt.After(time.Now()) {
				t.Errorf("sent at %v", c.SentAt)
			}
			return
		}
	}
	t.Error("no message was sent")
}
