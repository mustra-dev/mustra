package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

// A typing mistake in what a schedule does, or how often, was read as
// "install" and "daily": "uninstall" installed the package every night.
func TestAScheduleRefusesWhatItDoesNotKnow(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	who, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
	pkg := f.commandPackage()
	body := func(change map[string]any) map[string]any {
		b := map[string]any{"name": idgen.New("sched-"), "package_id": pkg, "agent_ids": f.ids[:1], "time_of_day": "03:00"}
		for k, v := range change {
			b[k] = v
		}
		return b
	}
	for _, bad := range []map[string]any{{"operation": "uninstall"}, {"operation": "Install"}, {"kind": "monthly"}, {"kind": "hourly"}} {
		act, rec := f.saveAction(s, who, "POST", "", body(bad))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%v: %d, saved as %q %q", bad, rec.Code, act.Operation, act.Kind)
		}
		for _, v := range bad {
			if !strings.Contains(rec.Body.String(), v.(string)) {
				t.Errorf("%v: the refusal does not name it: %s", bad, rec.Body)
			}
		}
	}
	// What is left out keeps its default.
	act, rec := f.saveAction(s, who, "POST", "", body(nil))
	if rec.Code != http.StatusOK || act.Operation != "install" || act.Kind != "daily" {
		t.Errorf("with neither: %d %s", rec.Code, rec.Body)
	}
	if act, rec = f.saveAction(s, who, "PUT", act.ID, body(map[string]any{"operation": "remove", "kind": "weekly", "weekday": 2})); rec.Code != http.StatusOK || act.Operation != "remove" {
		t.Errorf("update: %d %s", rec.Code, rec.Body)
	}
}
