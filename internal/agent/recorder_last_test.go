package agent

import "testing"

// The line of a session changes when it ends, which is not another logon.
func TestLastLineOfAnEndedSessionIsTheSameSession(t *testing.T) {
	open, ev, ok := logonFromLast("alice      ttys001      192.0.2.7        Mon Dec 29 08:18   still logged in")
	if !ok || ev.User != "alice" || ev.LogonType != "ttys001" || ev.Source != "192.0.2.7" || ev.Op != "success" {
		t.Fatalf("got %+v, %v", ev, ok)
	}
	for _, line := range []string{
		"alice      ttys001      192.0.2.7        Mon Dec 29 08:18 - 09:30  (01:12)",
		"alice      ttys001      192.0.2.7        Mon Dec 29 08:18 - crash  (1+01:12)",
	} {
		if ended, _, ok := logonFromLast(line); !ok || ended != open {
			t.Errorf("%q is another session: %q, want %q", line, ended, open)
		}
	}
	for _, line := range []string{
		"alice      ttys001      192.0.2.7        Mon Dec 29 08:19   still logged in",
		"alice      ttys002      192.0.2.7        Mon Dec 29 08:18   still logged in",
		"bob        ttys001      192.0.2.7        Mon Dec 29 08:18   still logged in",
	} {
		if other, _, ok := logonFromLast(line); !ok || other == open {
			t.Errorf("%q is taken for the same session", line)
		}
	}
	if _, ev, ok := logonFromLast("alice      console                       Thu Dec  4 08:01   still logged in"); !ok || ev.Source != "console" {
		t.Errorf("console logon: %+v, %v", ev, ok)
	}
	for _, line := range []string{"", "reboot time                                Mon Dec 29 08:00", "wtmp begins Mon Dec  1 10:00"} {
		if _, ev, ok := logonFromLast(line); ok {
			t.Errorf("%q read as %+v", line, ev)
		}
	}
}
