package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/server/auth"
)

// Reports and playbooks run daily, weekly or by hand. "once" was accepted,
// without a time to run at, and never ran.
func TestAScheduleThatNeverRunsIsRefused(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	who, _ := f.person(nil, auth.PermSettingsManage, auth.PermDeployManage, auth.PermFleetRead)
	for route, body := range map[string]string{
		"POST /api/reports":   `{"name":"once","sections":[{"source":"endpoints"}],"schedule_kind":"once"}`,
		"POST /api/playbooks": `{"name":"once","steps":[{"name":"Apply","kind":"patch","on_failure":"stop"}],"schedule_kind":"once"}`,
	} {
		rec := serveGated(s, route, "POST", "/", body, who, nil)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "daily or weekly") {
			t.Errorf("%s: %d %s", route, rec.Code, rec.Body)
		}
	}
}
