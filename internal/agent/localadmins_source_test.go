package agent

import "testing"

// On a German or French Windows, SYSTEM and INTERACTIVE among the
// administrators were reported as accounts of a domain.
func TestAdminSourceOnALocalizedWindows(t *testing.T) {
	for _, c := range []struct{ sid, domain, want string }{
		{"S-1-5-18", "NT AUTHORITY", "unknown"},
		{"S-1-5-18", "NT-AUTORITÄT", "unknown"},
		{"S-1-5-4", "AUTORITE NT", "unknown"},
		{"S-1-5-80-1-2-3-4-5", "NT SERVICE", "unknown"},
		{"S-1-5-32-544", "VORDEFINIERT", "builtin"},
		{"S-1-5-21-1-2-3-500", "PC1", "local"},
		{"S-1-5-21-1-2-3-500", "pc1", "local"},
		{"S-1-5-21-9-8-7-512", "CORP", "domain"},
		{"S-1-12-1-1-2-3-4", "AzureAD", "domain"},
		{"S-1-12-1-1-2-3-4", "", "domain"},
		{"S-1-5-21-9-8-7-1200", "", "unknown"}, // a deleted account
		{"", "CORP", "domain"},
	} {
		if got := adminSource(c.sid, c.domain, "PC1"); got != c.want {
			t.Errorf("%s in %q: %s, want %s", c.sid, c.domain, got, c.want)
		}
	}
}
