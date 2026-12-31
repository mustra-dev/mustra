package server

import (
	"strings"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/idgen"
	"github.com/mustra-dev/mustra/internal/server/auth"
)

// A one-time software schedule is off once it has run, so one that reached
// nobody has to say so; a daily one tries again tomorrow.
func TestOneTimeSoftwareScheduleThatReachesNobodySaysSo(t *testing.T) {
	f := newSoftwareRolloutFixture(t)
	s := f.server()
	who, _ := f.person(nil, auth.PermDeployManage, auth.PermFleetRead)
	mdmTestExec(t, `UPDATE agents SET last_heartbeat = now() - interval '2 days' WHERE agent_id = '`+f.ids[0]+`'`)
	pkg := f.commandPackage()
	for kind, want := range map[string]int{"once": 1, "daily": 0} {
		name := idgen.New(kind + "-")
		body := map[string]any{"name": name, "package_id": pkg, "operation": "install", "agent_ids": f.ids[:1], "kind": kind, "enabled": true}
		if kind == "once" {
			body["run_at"] = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
		} else {
			body["time_of_day"] = "03:00"
		}
		act, rec := f.saveAction(s, who, "POST", "", body)
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", kind, rec.Code, rec.Body)
		}
		f.fireAction(s, act.ID)
		told := f.notified(name)
		if len(told) != want {
			t.Errorf("%s: told %+v, want %d", kind, told, want)
		} else if want == 1 && (told[0].Severity != "warning" || !strings.Contains(told[0].Body, "new time")) {
			t.Errorf("told %+v", told[0])
		}
	}
}
