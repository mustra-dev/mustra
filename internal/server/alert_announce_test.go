package server

import (
	"testing"

	"github.com/mustra-dev/mustra/internal/store"
)

// A dashboard alert reaches the integrations once when it starts holding
// and once when it clears, never on every evaluation in between.
func TestAlertChangesAreAnnouncedOnce(t *testing.T) {
	s := &Server{}
	q := s.integrations().queue
	a := store.DashboardAlert{ID: "al-1", Name: "Critical vulns", Severity: "high"}

	steps := []struct {
		prev, now string
		want      string // title sent, or "" for nothing
	}{
		{"", "ok", ""},
		{"ok", "triggered", "Alert: Critical vulns"},
		{"triggered", "triggered", ""},
		{"triggered", "ok", "Cleared: Critical vulns"},
		{"ok", "ok", ""},
		{"", "triggered", "Alert: Critical vulns"},
		{"triggered", "error", ""},
	}
	for _, st := range steps {
		a.LastState = st.prev
		s.announceAlertChange(a, st.now, "detail", "/dashboards#view/db-1")
		select {
		case ev := <-q:
			if st.want == "" {
				t.Fatalf("%s→%s: sent %q, want nothing", st.prev, st.now, ev.Title)
			}
			if ev.Title != st.want || ev.Type != "alert" || ev.Severity != "error" || ev.Link == "" {
				t.Fatalf("%s→%s: got %+v", st.prev, st.now, ev)
			}
		default:
			if st.want != "" {
				t.Fatalf("%s→%s: nothing sent, want %q", st.prev, st.now, st.want)
			}
		}
	}
}

func TestAlertEventSeverity(t *testing.T) {
	for in, want := range map[string]string{"critical": "critical", "high": "error", "medium": "warning", "low": "notice", "": "warning"} {
		if got := alertEventSeverity(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
