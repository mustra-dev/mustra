package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/server/auth"
	"github.com/mustra-dev/mustra/internal/store"
)

// A save that is refused changes nothing. The first field used to be stored
// before the next was checked, and took effect at the next restart.
func TestRefusedAgentSettingsAreNotStored(t *testing.T) {
	f := newMCPFixture(t)
	admin := auth.WithUser(context.Background(), &store.User{ID: f.requester.ID, Username: f.requester.Username, IsAdmin: true})
	keys := []string{settingStaleAfterSeconds, settingOfflineExpirySeconds, settingAgentNATSURL}
	was, err := f.st.GetAllSettings(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, k := range keys {
			_ = f.st.SetSetting(context.Background(), k, was[k], "test")
		}
	})
	for _, k := range keys {
		if err := f.st.SetSetting(f.ctx, k, "", "test"); err != nil {
			t.Fatal(err)
		}
	}
	for _, body := range []string{
		`{"stale_after_seconds":77,"offline_expiry_seconds":10}`,
		`{"stale_after_seconds":77,"offline_expiry_seconds":7777,"agent_nats_url":"http://nats.example.com"}`,
		`{"stale_after_seconds":77,"offline_expiry_seconds":7777,"stream_retention_hours":100000}`,
	} {
		rec := httptest.NewRecorder()
		f.s.handleUpdateSettings(rec, httptest.NewRequestWithContext(admin, "PUT", "/api/admin/settings", strings.NewReader(body)))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", body, rec.Code, rec.Body)
		}
		now, err := f.st.GetAllSettings(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range keys {
			if now[k] != "" {
				t.Errorf("%s: refused, but %s is now %q", body, k, now[k])
				_ = f.st.SetSetting(f.ctx, k, "", "test")
			}
		}
	}
}

// The form sends the agents' address with every save, so one stored before it
// was checked must not keep the fields next to it from being changed.
func TestAnOldNATSAddressDoesNotBlockOtherSettings(t *testing.T) {
	ten, old, changed := 10, "nats://h:4222?x=1", "nats://h:4222?x=2"
	if err := checkAgentSettings(updateSettingsRequest{StaleAfterSeconds: &ten, AgentNATSURL: &old}, old); err != nil {
		t.Errorf("unchanged: %v", err)
	}
	if checkAgentSettings(updateSettingsRequest{AgentNATSURL: &changed}, old) == nil {
		t.Error("a new address that is not one was accepted")
	}
}
