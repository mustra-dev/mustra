package server

import (
	"context"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
)

// An alert is raised once, after what it is about was recorded. It goes out
// when the server is being stopped, and when the console's list cannot take it.
func TestAnAlertIsNotLostWithItsNotification(t *testing.T) {
	f := newMCPFixture(t)
	sent := func(word string) (n int) {
		for {
			select {
			case ev := <-f.s.integrations().queue:
				if strings.Contains(ev.Title, word) {
					n++
				}
			default:
				return n
			}
		}
	}
	stopped, cancel := context.WithCancel(f.ctx)
	cancel()
	word := idgen.New("stopped-")
	f.s.notify(stopped, "warning", "Threat Response", word, "with a zero byte: \x00", "")
	if n, listed := sent(word), alertsAbout(t, f.st, word); n != 1 || listed != 1 {
		t.Errorf("while stopping: sent %d times, listed %d times", n, listed)
	}

	mdmTestExec(t, `ALTER TABLE notifications RENAME TO notifications_away`)
	back := func() { mdmTestExec(t, `ALTER TABLE IF EXISTS notifications_away RENAME TO notifications`) }
	t.Cleanup(back)
	word = idgen.New("unlisted-")
	f.s.notify(f.ctx, "warning", "Threat Response", word, "", "")
	back()
	if n := sent(word); n != 1 {
		t.Errorf("without the list: sent %d times", n)
	}
}
