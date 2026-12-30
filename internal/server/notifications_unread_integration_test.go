package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/mustra-dev/mustra/internal/server/auth"
)

// The bell's badge counts every unread notification; the menu shows the newest
// 50 and offers "Mark all read" by its own count, which has to agree.
func TestNotificationListCountsUnreadBeyondItsPage(t *testing.T) {
	f := newMCPFixture(t)
	const source = "unread-count-test"
	t.Cleanup(func() { mdmTestExec(t, `DELETE FROM notifications WHERE source = $1`, source) })
	mdmTestExec(t, `INSERT INTO notifications (id, severity, title, source, created_at)
		SELECT 'ntf-unread-' || g, 'info', 'n', $1, now() + g * interval '1 second' FROM generate_series(1, 53) g`, source)
	mdmTestExec(t, `INSERT INTO notification_reads (notification_id, user_id) SELECT id, $1 FROM notifications
		WHERE id NOT IN ('ntf-unread-1', 'ntf-unread-2') ON CONFLICT DO NOTHING`, f.requester.ID)

	w := httptest.NewRecorder()
	r := httptest.NewRequest("GET", "/api/notifications", nil)
	f.s.handleListNotifications(w, r.WithContext(auth.WithUser(f.ctx, f.requester)))
	var out listNotificationsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if out.Unread != 2 || len(out.Notifications) != 50 {
		t.Errorf("unread %d of %d listed, want 2 of 50", out.Unread, len(out.Notifications))
	}
}
