package server

import (
	"context"
	"testing"
	"time"

	"github.com/mustra-dev/mustra/internal/store"
)

// "During maintenance" matches only while a window covering the endpoint
// is open. It used to ask the gate about a kind of work no window applies
// to, so any covered endpoint matched at every hour.
func TestDuringMaintenanceNeedsAnOpenWindow(t *testing.T) {
	window := func(change func(*store.MaintenanceWindow)) store.MaintenanceWindow {
		w := store.MaintenanceWindow{ID: "mw-1", Name: "Weeknights", Enabled: true, AppliesTo: []string{"patch"},
			Recurrence: "daily", StartTime: "22:00", DurationMinutes: 60, TimeBase: "zone", ObserveDST: true}
		if change != nil {
			change(&w)
		}
		return w
	}
	open := time.Date(2026, 10, 20, 22, 30, 0, 0, time.UTC)
	closed := time.Date(2026, 10, 20, 15, 0, 0, 0, time.UTC)
	everyone := map[string]map[string]bool{"mw-1": nil}
	for _, c := range []struct {
		name    string
		window  store.MaintenanceWindow
		members map[string]map[string]bool
		at      time.Time
		want    bool
	}{
		{"open", window(nil), everyone, open, true},
		{"covered but closed", window(nil), everyone, closed, false},
		{"a software window counts too", window(func(w *store.MaintenanceWindow) { w.AppliesTo = []string{"deploy"} }), everyone, open, true},
		{"disabled", window(func(w *store.MaintenanceWindow) { w.Enabled = false }), everyone, open, false},
		{"another platform's window", window(func(w *store.MaintenanceWindow) { w.Platform = "windows" }), everyone, open, false},
		{"not in effect yet", window(func(w *store.MaintenanceWindow) { w.StartDate = "2026-11-03" }), everyone, open, false},
		{"another group's window", window(nil), map[string]map[string]bool{"mw-1": {"agt-db": true}}, open, false},
		{"its group's window", window(nil), map[string]map[string]bool{"mw-1": {"agt-web": true}}, open, true},
	} {
		s := &Server{}
		s.windows.at, s.windows.cacheTTL = time.Now(), time.Hour
		s.windows.windows, s.windows.members = []store.MaintenanceWindow{c.window}, c.members
		s.windows.agents = map[string]store.AgentZone{"agt-web": {OS: "linux"}}
		l := compiledLabel{}
		l.crit.DuringMaintenance = true
		if got := s.labelMatches(context.Background(), l, "agt-web", "/usr/bin/x", "modified", c.at); got != c.want {
			t.Errorf("%s: matched %v, want %v", c.name, got, c.want)
		}
	}
}
