package agent

import (
	"testing"

	"golang.org/x/sys/windows"
)

// canQuarantine reports whether the test can use a quarantine folder. The
// folder belongs to Administrators, which only they and SYSTEM, as which the
// agent runs, can give it to; a service account such as CI's cannot.
func canQuarantine(t *testing.T) bool {
	t.Helper()
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		t.Fatal(err)
	}
	member, err := windows.Token(0).IsMember(admins)
	return err == nil && member && windows.GetCurrentProcessToken().IsElevated()
}
