package server

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/server/auth"
)

// Automatic patching acts on every endpoint, so a role limited to some of
// them neither changes it nor is offered to.
func TestThreatSettingsTakeTheWholeFleet(t *testing.T) {
	f := newMCPFixture(t)
	was, _ := f.st.GetSetting(f.ctx, settingThreatAutoRemediation)
	t.Cleanup(func() { _ = f.st.SetSetting(context.Background(), settingThreatAutoRemediation, was, "test") })
	f.online("outside")
	scoped := f.scopedUser(f.staticGroup(f.online("inside")), auth.PermFleetRead, auth.PermPatchesManage)
	whole := f.user(auth.PermFleetRead, auth.PermPatchesManage)
	const body = `{"enabled":true,"after_days":3}`
	if w := f.route(scoped, "PUT /api/threat-settings", "", body); w.Code != http.StatusForbidden {
		t.Errorf("a limited role: %d %s, want 403", w.Code, w.Body)
	}
	if now, _ := f.st.GetSetting(f.ctx, settingThreatAutoRemediation); now != was {
		t.Errorf("a limited role stored %s", now)
	}
	if w := f.route(whole, "PUT /api/threat-settings", "", body); w.Code != http.StatusOK {
		t.Errorf("a role over the whole fleet: %d %s", w.Code, w.Body)
	}
	for u, want := range map[string]bool{scoped.ID: false, whole.ID: true} {
		who := scoped
		if u == whole.ID {
			who = whole
		}
		w := f.route(who, "GET /api/threat-settings", "", "")
		if got := strings.Contains(w.Body.String(), `"editable":true`); w.Code != http.StatusOK || got != want {
			t.Errorf("GET: %d %s, want editable %v", w.Code, w.Body, want)
		}
	}
}
