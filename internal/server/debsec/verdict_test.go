package debsec

import "testing"

// The tracker's fixed version "0" says that the release never had the bug. It
// was shown as a version: "fixed in 0 (Debian backport)".
func TestNeverAffectedIsNotAVersion(t *testing.T) {
	ix := NewIndex()
	ix.entries = map[string]map[string]map[string]releaseEntry{"openssl": {
		"CVE-2026-1": {"bookworm": {Status: "resolved", FixedVersion: "0", Urgency: "not yet assigned"}},
		"CVE-2026-2": {"bookworm": {Status: "resolved", FixedVersion: "3.0.11-1~deb12u2"}},
	}}
	for cve, want := range map[string]string{
		"CVE-2026-1": "Debian: this release is not affected",
		"CVE-2026-2": "fixed in 3.0.11-1~deb12u2 (Debian backport)",
	} {
		v := ix.Lookup("openssl", cve, "bookworm", "3.0.11-1~deb12u3")
		if v.Actionable() || v.Suppressed() != want {
			t.Errorf("%s: actionable %v, %q, want %q", cve, v.Actionable(), v.Suppressed(), want)
		}
	}
}
